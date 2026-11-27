import time
import pytest
from isoc_web.browser import LocalFixturePolicy
from isoc_web.http_engine import Document, HttpEngine, NeedsBrowser


def test_html_extraction_and_untrusted_content_boundary():
    d=Document()
    d.feed('<title>Document</title><nav>Navigation</nav><main data-authenticated><p>Read this <strong>document</strong></p><script>not document text</script><a href="/a">A <b>link</b></a><style>ignored</style></main><footer>Footer</footer>')
    d.close()
    assert d.authenticated and not d.login
    assert ' '.join(' '.join(d.text).split())=='Read this document A link'
    assert d.links==[('/a','A link')]


def test_cookie_transfer_preserves_scope_and_ignores_expired():
    engine=HttpEngine(LocalFixturePolicy('http://127.0.0.1:12345'))
    storage={'cookies':[{'name':'live','value':'fixture','domain':'127.0.0.1','path':'/docs','expires':-1,'httpOnly':True,'secure':False,'sameSite':'Strict'},{'name':'old','value':'expired','domain':'127.0.0.1','path':'/','expires':time.time()-60,'httpOnly':True,'secure':False,'sameSite':'Lax'}],'origins':[{'origin':'http://127.0.0.1:12345','localStorage':[{'name':'x','value':'y'}]}]}
    cookies=engine._cookie_jar(storage)
    assert [c.name for c in cookies.jar]==['live']
    restored=engine._storage(storage,cookies.jar)
    assert restored['cookies']==[storage['cookies'][0]]
    assert restored['origins']==storage['origins']
    assert len(storage['cookies'])==2


@pytest.mark.parametrize('changes',[{'domain':'example.com'},{'secure':True},{'partitionKey':'https://example.com'},{'path':'relative'}])
def test_unsupported_browser_cookie_not_flattened(changes):
    engine=HttpEngine(LocalFixturePolicy('http://127.0.0.1:12345'))
    cookie={'name':'auth','value':'fixture','domain':'127.0.0.1','path':'/','expires':-1,'httpOnly':True,'secure':False,'sameSite':'Strict'}
    cookie.update(changes)
    with pytest.raises(NeedsBrowser):engine._cookie_jar({'cookies':[cookie],'origins':[]})
