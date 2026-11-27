"""Generate a fresh synthetic-only Keycloak realm import, without printing secrets."""
import json
import os
import secrets
import sys
from pathlib import Path

def main(root):
    if not root.is_dir() or root.is_symlink() or root.stat().st_mode & 0o077:
        raise ValueError('private PoC directory required')
    template=Path(__file__).resolve().parents[1]/'config/keycloak-poc-realm.example.json'
    data=json.loads(template.read_text())
    assert data['realm']=='isoc-poc'
    for user in data['users']:
        assert user['email'].endswith('@example.invalid')
        user['credentials']=[{'type':'password','value':secrets.token_urlsafe(24),'temporary':False}]
    out=root/'keycloak/data/import/isoc-poc-realm.json'
    out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(data,f)
    print('Synthetic realm import created; credentials remain local.')

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('usage: prepare_keycloak_poc.py PRIVATE_POC_ROOT')
    main(Path(sys.argv[1]))
