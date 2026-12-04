"""Verify the six explicitly configured loopback TLS connections using public certificates."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys

CERTIFICATES = re.compile(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)
HYBRID_GROUP = 'X25519MLKEM768'
SERVICE_PEERS = {
    'verifier': (8767, 'services/verifier/server.pem'),
    'wallet': (8768, 'services/wallet/server.pem'),
    'idp': (9443, 'public/idp.pem'),
    'sp': (9444, 'public/sp.pem'),
    'postgres': (15432, 'postgres/config/server.pem'),
    'openbao': (18210, 'openbao/config/tls.pem'),
}


def openssl(*command, data=b''):
    process = subprocess.run(['openssl', *command], input=data, capture_output=True, timeout=12)
    if process.returncode:
        raise ValueError('certificate or connection validation failed')
    return process.stdout


def certificates(bundle, *, only_pem=True):
    entries = CERTIFICATES.findall(bundle)
    if not entries or only_pem and CERTIFICATES.sub(b'', bundle).strip():
        raise ValueError('expected PEM certificates')
    return entries


def ec_spki(pem):
    details = openssl('x509', '-noout', '-text', data=pem)
    signatures = re.findall(rb'^\s*Signature Algorithm:\s*([^\r\n]+)', details, re.M)
    if not signatures or any(s.strip() not in (b'ecdsa-with-SHA256', b'ecdsa-with-SHA384', b'ecdsa-with-SHA512') for s in signatures):
        raise ValueError('certificate is outside the EC signature policy')
    if not re.search(rb'^\s*ASN1 OID: (prime256v1|secp384r1|secp521r1)\s*$', details, re.M):
        raise ValueError('certificate public key is outside the EC curve policy')
    public = openssl('x509','-noout','-pubkey',data=pem)
    return hashlib.sha256(openssl('pkey','-pubin','-outform','DER',data=public)).hexdigest()


def handshake(name, port, ca, require_hybrid=False, *, client=None):
    setup = ['-starttls','postgres'] if name == 'postgres' else []
    protocol = ['-tls1_3','-groups',HYBRID_GROUP,'-no_ticket'] if require_hybrid else []
    run = openssl if client is None else client
    peer = run('s_client',*setup,*protocol,'-connect',f'127.0.0.1:{port}','-servername','localhost',
               '-verify_return_error','-verify_hostname','localhost','-CAfile',str(ca),
               '-no-CApath','-no-CAstore','-showcerts')
    if require_hybrid and not re.search(rb'^Negotiated TLS1\.3 group: X25519MLKEM768\r?$',peer,re.M):
        raise ValueError('verified TLS 1.3 handshake did not report X25519MLKEM768')
    return certificates(peer, only_pem=False)


def check(root, nginx, live, require_hybrid=False):
    if require_hybrid and not live:
        raise ValueError('hybrid negotiation requires a live handshake')
    services = root / 'services'
    trusted = {'verifier':[nginx/'tjipp-api-tls.crt'], 'wallet':[nginx/'tjipp-wallet-tls.crt'],
               'idp':[nginx/'tjipp-idp-tls.crt'], 'sp':[nginx/'tjipp-sp-tls.crt'],
               'postgres':[services/name/'postgres-ca.pem' for name in ('verifier','wallet','bridge','continuity')],
               'openbao':[services/name/'bao-ca.pem' for name in ('verifier','wallet','bridge')]}
    seen = set()
    for name, (port, relative_leaf) in SERVICE_PEERS.items():
        leaf = root / relative_leaf
        try:
            chain = certificates(leaf.read_bytes())
            key = ec_spki(chain[0])
            for cert in chain[1:]:
                ec_spki(cert)
            if key in seen:
                raise ValueError('separate TLS keys required per service')
            seen.add(key)
            for ca in trusted[name]:
                for cert in certificates(ca.read_bytes()):
                    ec_spki(cert)
                # The profile explicitly provisions a trust file for each client.
                validation = ['-no-CApath','-no-CAstore','-CAfile',str(ca),'-verify_hostname','localhost','-purpose','sslserver']
                if len(chain) > 1:
                    validation.extend(['-untrusted',str(leaf)])
                openssl('verify',*validation,str(leaf))
                if live:
                    presented = handshake(name,port,ca,require_hybrid)
                    if ec_spki(presented[0]) != key:
                        raise ValueError('installed peer differs from staged public key')
                    for cert in presented[1:]:
                        ec_spki(cert)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError(name + ': ' + str(error)) from None
        mode = 'verified handshake' if live else 'verified files'
        print(name, key, mode + (' TLSv1.3 X25519MLKEM768' if require_hybrid else ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--nginx-directory', type=Path, default=Path('/etc/nginx'))
    parser.add_argument('--live', action='store_true', help='also handshake with each installed loopback service')
    parser.add_argument('--require-hybrid', action='store_true', help='with --live, require TLS 1.3 and X25519MLKEM768 on all six connections')
    options = parser.parse_args()
    try:
        check(options.directory, options.nginx_directory, options.live, options.require_hybrid)
    except ValueError as failure:
        sys.exit(str(failure))
