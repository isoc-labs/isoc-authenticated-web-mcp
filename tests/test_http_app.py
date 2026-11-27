import asyncio
import os
import socket
import time
from contextlib import asynccontextmanager,AsyncExitStack
import httpx
import uvicorn
from playwright.async_api import async_playwright
from isoc_web.http_app import create_http_app
from isoc_web.site_http import SiteSession
from isoc_web.state import State
from test_e2e import client,call
from test_public_http import Fixture,make_site

CHROME=os.environ.get('ISOC_TEST_CHROMIUM')
# Mock-site browser tests may run without the Chromium sandbox only in the isolated, one-shot
# GitHub Actions environment (scripts/test.sh sets the opt-out there). Never honoured elsewhere.
SANDBOX = not (os.environ.get('ISOC_TEST_NO_SANDBOX') == '1' and os.environ.get('GITHUB_ACTIONS') == 'true')

@asynccontextmanager
async def serve(root,sites,factory,oauth_factory=None):
    sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(128)
    base=f'http://127.0.0.1:{sock.getsockname()[1]}'
    app=create_http_app(root,sites,base,factory,oauth=oauth_factory(base) if oauth_factory else None)
    srv=uvicorn.Server(uvicorn.Config(app,log_level='error',access_log=False,lifespan='on'))
    task=asyncio.create_task(srv.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if srv.started:break
            if task.done():await task
            await asyncio.sleep(.03)
        assert srv.started;yield base
    finally:srv.should_exit=True;await asyncio.wait_for(task,10);sock.close()

async def login_ui(page,link,email):
    await page.goto(link)
    await page.locator('input[name=email]').fill(email)
    await page.get_by_role('button',name='Continue').click()
    await page.locator('input[name=code]').wait_for()
    # Mobile app switch / browser reload must recover OTP step from server.
    await page.reload()
    await page.locator('input[name=code]').wait_for()
    # Restore the original URL, as an in-app webview may do after app switching.
    await page.goto(link)
    await page.locator('input[name=code]').wait_for()
    await page.locator('input[name=code]').fill('123456')
    await page.get_by_role('button',name='Continue').click()
    await page.get_by_text('Login completed. Return to your AI chat.').wait_for(timeout=10000)


def test_http_mcp_real_ui_two_users_and_restart(tmp_path):
    assert CHROME and os.path.isfile(CHROME)
    a=make_site('docs.example.com');b=make_site('other.example.com',False);f=Fixture();root=tmp_path/'state';s=State(root);ta,tb=s.provision(),s.provision();s.close()
    async def run():
        async with serve(root,[a,b],f.session) as base:
            async with httpx.AsyncClient() as h:
                assert (await h.post(base+'/mcp',json={})).status_code==401
            async with client(base,ta) as ca,client(base,tb) as cb:
                assert {t.name for t in (await ca.list_tools()).tools}=={'authenticate','auth_status','search','fetch','logout'}
                la=(await call(ca,'authenticate',website=a.origin))['login_url']
                lb=(await call(cb,'authenticate',website=a.origin))['login_url']
                async with async_playwright() as pw:
                    browser=await pw.chromium.launch(executable_path=CHROME,headless=True,chromium_sandbox=SANDBOX)
                    try:
                        page=await browser.new_page();await login_ui(page,la,'alice@example.com')
                        assert (await call(cb,'auth_status',website=a.origin))['status']=='login_required'
                        await login_ui(page,lb,'bob@example.com')
                        lc=(await call(ca,'authenticate',website=b.origin))['login_url'];await login_ui(page,lc,'alice@example.com')
                    finally:await browser.close()
                assert (await call(ca,'search',website=a.origin,query='network'))['results'][0]['title']=='Network alice'
                doc=await call(cb,'fetch',url=a.origin+'/docs/network.htm')
                assert doc['text'].endswith('bob at docs.example.com')
                assert doc['offset']==0 and doc['next_offset'] is None and doc['total_characters']==len(doc['text'])
                assert (await call(cb,'fetch',url=a.origin+'/docs/network.htm',offset=1,revision=doc['revision']))['text']==doc['text'][1:]
                assert (await call(cb,'fetch',url=a.origin+'/docs/network.htm',offset=1))['status']=='error'
                assert (await call(ca,'search',website=b.origin,query='network'))['status']=='partial_search'
                assert (await call(ca,'fetch',url=a.origin+'/docs/redirect'))['status']=='error'
                assert (await call(ca,'fetch',url=a.origin+'/docs/logout-redirect'))['status']=='error'
                assert (await call(cb,'auth_status',website=b.origin))['status']=='login_required'
        async with serve(root,[a,b],f.session) as base:
            async with client(base,ta) as ca,client(base,tb) as cb:
                assert (await call(ca,'fetch',url=a.origin+'/docs/network.htm'))['text'].endswith('alice at docs.example.com')
                doc=await call(cb,'fetch',url=a.origin+'/docs/network.htm')
                assert doc['text'].endswith('bob at docs.example.com')
                assert doc['offset']==0 and doc['next_offset'] is None and doc['total_characters']==len(doc['text'])
                assert (await call(cb,'fetch',url=a.origin+'/docs/network.htm',offset=1,revision=doc['revision']))['text']==doc['text'][1:]
                assert (await call(cb,'fetch',url=a.origin+'/docs/network.htm',offset=1))['status']=='error'
                assert (await call(ca,'logout',website=a.origin))['status']=='logged_out'
                assert (await call(ca,'auth_status',website=a.origin))['status']=='login_required'
                assert (await call(ca,'auth_status',website=b.origin))['status']=='authenticated'
                assert (await call(cb,'auth_status',website=a.origin))['status']=='authenticated'
    asyncio.run(run())


def test_twenty_active_full_mcp_paths_and_overload(tmp_path):
    site=make_site('docs.example.com');root=tmp_path/'state';state=State(root);tokens=[]
    for i in range(21):
        token=state.provision();tokens.append(token)
        state.save(state.subject(token),site.origin,{'kind':'http-v1','cookies':[{'name':'session','value':f'user{i}','domain':'docs.example.com','domain_specified':False,'path':'/','secure':True,'expires':None,'rest':{}}]})
    state.close()
    async def run():
        reached=asyncio.Event();release=asyncio.Event();seen=set()
        async def handler(r):
            user=r.headers['cookie'].split('session=')[1]
            if r.url.path=='/docs/home.htm':
                seen.add(user)
                if len(seen)==20:reached.set()
                if user!='user20':await release.wait()
                return httpx.Response(200,headers={'content-type':'text/html'},text='Private docs for '+user)
            return httpx.Response(200,headers={'content-type':'text/html'},text='Document for '+user)
        def factory(site,storage=None):return SiteSession(site,storage,httpx.MockTransport(handler))
        async with serve(root,[site],factory) as base:
            async with AsyncExitStack() as stack:
                clients=[await stack.enter_async_context(client(base,t)) for t in tokens]
                start=time.perf_counter();tasks=[asyncio.create_task(call(c,'fetch',url=site.origin+'/docs/network.htm')) for c in clients[:20]]
                try:
                    await asyncio.wait_for(reached.wait(),8)
                    assert len(seen)==20
                    busy=await call(clients[20],'fetch',url=site.origin+'/docs/network.htm');assert busy['status']=='busy'
                    release.set();results=await asyncio.gather(*tasks)
                    for i,r in enumerate(results):assert r['status']=='ok' and r['text']==f'Document for user{i}'
                    assert (await call(clients[20],'fetch',url=site.origin+'/docs/network.htm'))['text']=='Document for user20'
                    print(f'MCP_20_SYNTHETIC_CONCURRENT_PASS elapsed={time.perf_counter()-start:.3f}s')
                finally:release.set();await asyncio.gather(*tasks,return_exceptions=True)
    asyncio.run(run())


def test_external_oauth_verifier_on_real_mcp_resource(tmp_path):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from isoc_web.oauth import OAuthVerifier
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    site=make_site('docs.example.com');issuer='https://issuer.example.com';f=Fixture();root=tmp_path/'state'
    def verifier(base):return OAuthVerifier(issuer,base+'/mcp',private.public_key(),'test-key')
    async def run():
        async with serve(root,[site],f.session,verifier) as base:
            now=int(time.time());claims={'iss':issuer,'aud':base+'/mcp','sub':'user-a','client_id':'test-client','scope':'web:read','iat':now,'exp':now+120}
            token=jwt.encode(claims,private,algorithm='RS256',headers={'typ':'at+jwt','kid':'test-key'})
            invalid=jwt.encode({**claims,'aud':'https://wrong.example.com/mcp'},private,algorithm='RS256',headers={'typ':'at+jwt','kid':'test-key'})
            async with httpx.AsyncClient() as h:
                meta=await h.get(base+'/.well-known/oauth-protected-resource/mcp')
                assert meta.status_code==200 and meta.json()['authorization_servers']==[issuer+'/']
                denied=await h.post(base+'/mcp',headers={'Authorization':'Bearer '+invalid},json={});assert denied.status_code==401
            async with client(base,token) as c:
                assert (await call(c,'auth_status',website=site.origin))['status']=='login_required'
    asyncio.run(run())
