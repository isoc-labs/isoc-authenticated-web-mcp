"""Generate a private Keycloak realm import from an operator-downloaded Google OAuth JSON.
No network calls, no secret printing, no client registrations, no service activation.
"""
import json
import os
import re
import stat
import sys
from pathlib import Path

BASE = 'https://browser.isoc.ooo/auth'
REALM = 'isoc-web'
ISSUER = BASE + '/realms/' + REALM
CALLBACK = ISSUER + '/broker/google/endpoint'
RESOURCE = 'https://browser.isoc.ooo/mcp'


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'r') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ValueError('OAuth input must be an owner-only regular file')
        if st.st_size > 65536:
            raise ValueError('OAuth input too large')
        return json.load(f)


def realm_config(data):
    web = data.get('web')
    if not isinstance(web, dict) or 'installed' in data:
        raise ValueError('Google Web application credentials required')
    client = web.get('client_id', '')
    secret = web.get('client_secret', '')
    if not isinstance(client, str) or not re.fullmatch(r'[A-Za-z0-9_-]+\.apps\.googleusercontent\.com', client):
        raise ValueError('invalid Google client ID')
    if not isinstance(secret, str) or not 12 <= len(secret) <= 512 or any(c.isspace() for c in secret):
        raise ValueError('invalid Google client secret')
    if web.get('redirect_uris') != [CALLBACK]:
        raise ValueError('Google callback must match the single dedicated HTTPS redirect')
    return {
        'realm': REALM, 'enabled': True, 'sslRequired': 'all',
        'registrationAllowed': False, 'resetPasswordAllowed': False,
        'duplicateEmailsAllowed': False, 'bruteForceProtected': True,
        'accessTokenLifespan': 300,
        'users': [],
        # No synthetic or existing local accounts, no MCP OAuth clients until
        # their actual callback/registration policies are qualified.
        'clients': [],
        'identityProviders': [{
            'alias': 'google', 'providerId': 'google', 'enabled': True,
            'displayName': 'Sign in with Google',
            'trustEmail': False, 'storeToken': False,
            'addReadTokenRoleOnCreate': False, 'linkOnly': False,
            'firstBrokerLoginFlowAlias': 'first broker login',
            'config': {
                'clientId': client, 'clientSecret': secret,
                'defaultScope': 'openid email profile',
                'syncMode': 'IMPORT',
            },
        }],
        'clientScopes': [{
            'name': 'web:read', 'protocol': 'openid-connect',
            'attributes': {'include.in.token.scope': 'true'},
            'protocolMappers': [{
                'name': 'isoc-resource', 'protocol': 'openid-connect',
                'protocolMapper': 'oidc-audience-mapper',
                'config': {'included.custom.audience': RESOURCE,
                           'access.token.claim': 'true', 'id.token.claim': 'false'},
            }],
        }],
    }


def prepare(source, destination):
    parent = destination.parent
    st = parent.stat()
    if parent.is_symlink() or not parent.is_dir() or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError('private output directory required')
    config = realm_config(read_private(source))
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(config, f, indent=2)
        f.write('\n')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: prepare_google_realm.py PRIVATE_GOOGLE_JSON NEW_PRIVATE_REALM_JSON')
    try:
        prepare(Path(sys.argv[1]), Path(sys.argv[2]))
    except (ValueError, OSError):
        raise SystemExit('Configuration rejected; verify private files, Google Web application type, and exact callback. No secrets printed.')
    print('Private Google realm import prepared. No services changed.')
