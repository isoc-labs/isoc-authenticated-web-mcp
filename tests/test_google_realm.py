import importlib.util
import json
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('prepare_google_realm', Path(__file__).resolve().parents[1]/'scripts/prepare_google_realm.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixture():
    return {'web': {'client_id': 'synthetic-test.apps.googleusercontent.com',
                    'client_secret': 'synthetic-only-secret',
                    'redirect_uris': [mod.CALLBACK]}}


def test_private_google_realm(tmp_path):
    tmp_path.chmod(0o700)
    source=tmp_path/'input.json';source.write_text(json.dumps(fixture()));source.chmod(0o600)
    dest=tmp_path/'realm.json'
    mod.prepare(source,dest)
    assert dest.stat().st_mode & 0o777 == 0o600
    d=json.loads(dest.read_text())
    assert d['realm']=='isoc-web' and not d['users'] and not d['clients']
    assert not d['registrationAllowed']
    provider=d['identityProviders'][0]
    assert provider['providerId']=='google' and not provider['trustEmail'] and not provider['storeToken']
    assert provider['config']['defaultScope']=='openid email profile'
    assert provider['firstBrokerLoginFlowAlias']=='first broker login'
    assert d['clientScopes'][0]['protocolMappers'][0]['config']['included.custom.audience']==mod.RESOURCE
    with pytest.raises(FileExistsError):mod.prepare(source,dest)


@pytest.mark.parametrize('change',[{'redirect_uris':['https://evil.example.com/callback']},{'redirect_uris':[mod.CALLBACK,'https://evil.example.com/callback']},{'client_id':'not-google'},{'client_secret':''}])
def test_bad_config_rejected(change):
    d=fixture();d['web'].update(change)
    with pytest.raises(ValueError):mod.realm_config(d)


def test_shared_or_symlink_input_rejected(tmp_path):
    tmp_path.chmod(0o700)
    f=tmp_path/'input';f.write_text(json.dumps(fixture()));f.chmod(0o644)
    with pytest.raises(ValueError):mod.prepare(f,tmp_path/'out')
    f.chmod(0o600);link=tmp_path/'link';link.symlink_to(f)
    with pytest.raises(OSError):mod.prepare(link,tmp_path/'out')
