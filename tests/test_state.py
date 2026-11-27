import pytest
from isoc_web.state import State
from isoc_web.browser import LocalFixturePolicy


def test_identity_and_encrypted_storage(tmp_path):
    root=tmp_path/'state'
    s=State(root); ta,tb=s.provision(),s.provision(); a,b=s.subject(ta),s.subject(tb)
    assert a and b and a!=b and s.subject('invalid') is None
    origin='http://127.0.0.1:12345'
    storage={'cookies':[{'name':'session','value':'synthetic-secret'}],'origins':[]}
    s.save(a,origin,storage)
    assert b'synthetic-secret' not in s.path(a,origin).read_bytes()
    assert s.load(b,origin) is None
    s.path(b,origin).write_bytes(s.path(a,origin).read_bytes())
    with pytest.raises(ValueError,match='identity mismatch'):s.load(b,origin)
    s.delete(b,origin);s.close()
    s=State(root);assert s.subject(ta)==a and s.load(a,origin)==storage
    s.save(b,origin,{'cookies':[],'origins':[]});s.delete(a,origin)
    assert s.load(a,origin) is None and s.load(b,origin) is not None;s.close()

@pytest.mark.parametrize('url',['https://example.com/','http://127.0.0.1:12346/','file:///etc/passwd','http://evil@127.0.0.1:12345/','http://127.0.0.1:12345.evil/'])
def test_development_origin_boundary(url):
    with pytest.raises(ValueError):LocalFixturePolicy('http://127.0.0.1:12345').check(url)

def test_only_loopback_fixture():
    with pytest.raises(ValueError):LocalFixturePolicy('https://docs.stellarcyber.ai')


def test_offline_backup_and_restore(tmp_path):
    from isoc_web.backup import backup
    root=tmp_path/'state'; dest=tmp_path/'backup'; origin='http://127.0.0.1:12345'
    s=State(root); token=s.provision(); subject=s.subject(token)
    storage={'cookies':[],'origins':[]};s.save(subject,origin,storage);s.close()
    backup(root,dest)
    assert dest.stat().st_mode & 0o077 == 0
    assert all(p.stat().st_mode & 0o077 == 0 for p in dest.iterdir())
    with pytest.raises(ValueError):backup(root,dest)
    with pytest.raises(ValueError):backup(root,root/'nested')
    restored=State(dest);assert restored.subject(token)==subject
    assert restored.load(subject,origin)==storage;restored.close()
