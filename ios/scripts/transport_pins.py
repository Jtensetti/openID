#!/usr/bin/env python3
"""Build a release Info.plist from operator-owned public EC keys; verify the final bundle."""
import argparse
import base64
import hashlib
from pathlib import Path
import plistlib
import re
import subprocess
from urllib.parse import urlsplit

WALLET_HOSTS = {'api.openid.tensetti.io', 'api.folkidentitet.se'}


def authority(value):
    parts = urlsplit(value)
    if (not parts.hostname or value != 'https://' + parts.hostname + '/revoke'
            or parts.hostname in WALLET_HOSTS):
        raise ValueError('a separate HTTPS revocation authority ending in /revoke is required')
    return parts.hostname


def wallet_origin(value):
    wallet = urlsplit(value)
    if not wallet.hostname:
        raise ValueError('wallet host required')
    prefix = 'https://' + wallet.hostname
    if value != prefix + (':' + str(wallet.port) if wallet.port else ''):
        raise ValueError('exact wallet HTTPS origin with optional port required')
    return prefix if wallet.port in (None, 443) else value


def public_pin(path):
    # Input is SubjectPublicKeyInfo PEM, exported by the key custodian.
    data = Path(path).read_bytes()
    if not data.startswith(b'-----BEGIN PUBLIC KEY-----') or data.count(b'-----BEGIN ') != 1:
        raise ValueError('one public EC key in PEM format required')
    command = ['openssl', 'pkey', '-pubin']
    desc = subprocess.run(command+['-text','-noout'],input=data,capture_output=True,check=True).stdout
    if not re.search(rb'^ASN1 OID: (prime256v1|secp384r1|secp521r1)$',desc,re.M):
        raise ValueError('expected a named EC public key')
    der = subprocess.run(command+['-outform','DER'],input=data,capture_output=True,check=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def validate(info):
    routes = info['TjippRevocationAuthorities']
    if not isinstance(routes, dict) or not routes:
        raise ValueError('configure a separate revocation route for each wallet')
    authorities = {authority(url) for url in routes.values()}
    ats = info['NSAppTransportSecurity']
    if set(ats) != {'NSPinnedDomains'}: raise ValueError('unexpected transport exceptions')
    domains = ats['NSPinnedDomains']
    retired = set(info.get('TjippRetiredWalletHosts', []))
    if (retired - WALLET_HOSTS or retired & set(domains) or not authorities <= set(domains)
            or not WALLET_HOSTS - retired <= set(domains) or retired == WALLET_HOSTS):
        raise ValueError('each wallet host must be pinned or explicitly retired; the independent authority requires pins')
    if any(wallet_origin(origin) != origin for origin in routes):
        raise ValueError('canonical wallet origin required')
    route_hosts = {urlsplit(origin).hostname for origin in routes}
    if (route_hosts != set(domains) - authorities
            or not {'https://' + host for host in WALLET_HOSTS - retired} <= set(routes)):
        raise ValueError('each active wallet must have its expected route, including standard port on built-in origins')
    for name, value in domains.items():
        if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}',name):
            raise ValueError('exact DNS name required')
        if set(value) != {'NSPinnedLeafIdentities'}: raise ValueError('exact leaf pins required')
        pins = value['NSPinnedLeafIdentities']
        if any(set(p) != {'SPKI-SHA256-BASE64'} for p in pins): raise ValueError('invalid pin entry')
        decoded = {base64.b64decode(p['SPKI-SHA256-BASE64'],validate=True) for p in pins}
        if any(base64.b64encode(base64.b64decode(p['SPKI-SHA256-BASE64'])).decode() != p['SPKI-SHA256-BASE64'] for p in pins):
            raise ValueError('canonical base64 required')
        if len(decoded) < 2 or any(len(p)!=32 for p in decoded): raise ValueError('active and distinct backup required')
    for host in authorities:
        revoke = {p['SPKI-SHA256-BASE64'] for p in domains[host]['NSPinnedLeafIdentities']}
        wallet_keys = (p['SPKI-SHA256-BASE64'] for n,v in domains.items() if n not in authorities
                       for p in v['NSPinnedLeafIdentities'])
        if revoke.intersection(wallet_keys):
            raise ValueError('revocation authority must have independent pins')


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='operation',required=True)
    verify = commands.add_parser('verify'); verify.add_argument('plist',type=Path)
    prepare = commands.add_parser('prepare')
    prepare.add_argument('source',type=Path); prepare.add_argument('output',type=Path)
    prepare.add_argument('--revocation-url', help='authority for a release with exactly one wallet origin')
    prepare.add_argument('--authority-for', nargs=2, action='append', default=[], metavar=('WALLET_HOST','HTTPS_URL'))
    prepare.add_argument('--retired',choices=sorted(WALLET_HOSTS),action='append',default=[])
    prepare.add_argument('--host',action='append',nargs=3,metavar=('HOST','ACTIVE_PUBLIC_PEM','BACKUP_PUBLIC_PEM'),required=True)
    args = parser.parse_args()
    if args.operation == 'verify':
        validate(plistlib.loads(args.plist.read_bytes()))
        return
    info = plistlib.loads(args.source.read_bytes())
    domains = {}
    for host, active, backup in args.host:
        if host in domains: raise ValueError('duplicate host')
        domains[host] = {'NSPinnedLeafIdentities':[{'SPKI-SHA256-BASE64':public_pin(k)} for k in (active,backup)]}
    info['NSAppTransportSecurity'] = {'NSPinnedDomains':domains}
    routes = {}
    if args.revocation_url:
        wallets = set(domains) - {authority(args.revocation_url)}
        if len(wallets) != 1 or args.authority_for:
            raise ValueError('use explicit --authority-for entries when multiple wallets are shipped')
        routes['https://' + wallets.pop()] = args.revocation_url
    for wallet, url in args.authority_for:
        origin = wallet_origin('https://' + wallet)
        if origin in routes or wallet == authority(url): raise ValueError('unexpected or duplicate wallet origin')
        routes[origin] = url
    info['TjippRevocationAuthorities'] = routes
    info['TjippRetiredWalletHosts'] = args.retired
    validate(info)
    with args.output.open('xb') as out: plistlib.dump(info,out)


if __name__ == '__main__':
    main()
