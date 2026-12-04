"""Canonical identifier for the exact operator-supplied passport policy."""
import hashlib
import re


def policy_revision(value):
    if len(value) > 8192 or not re.fullmatch(r'(?:ec-rsa|ec)(?:;(?:key=[a-f0-9]{64}|oid=[0-2](?:\.[0-9]{1,10}){1,15}))*', value):
        raise ValueError('invalid passport trust policy')
    return hashlib.sha256(value.encode('ascii')).hexdigest()
