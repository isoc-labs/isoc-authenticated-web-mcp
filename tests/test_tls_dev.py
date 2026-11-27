import asyncio
import base64
import hashlib
import os
import socket
import ssl
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from playwright.async_api import async_playwright
from isoc_web.http_app import create_http_app
from isoc_web.state import State
from test_http_app import login_ui
from test_e2e import call
from test_public_http import Fixture,make_site

CHROME=os.environ.get('ISOC_TEST_CHROMIUM')
# Mock-site browser tests may run without the Chromium sandbox only in the isolated, one-shot
# GitHub Actions environment (scripts/test.sh sets the opt-out there). Never honoured elsewhere.
SANDBOX = not (os.environ.get('ISOC_TEST_NO_SANDBOX') == '1' and os.environ.get('GITHUB_ACTIONS') == 'true')


def test_real_site_requires_tls(tmp_path):
    with pytest.raises(ValueError,match='requires loopback HTTPS'):
        create_http_app(tmp_path/'state',[make_site('docs.example.com')],'http://127.0.0.1:8765')
    assert not (tmp_path/'state').exists()


@asynccontextmanager
async def tls_server(root,certdir,sites,factory=None):
    sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(128)
    base=f'https://127.0.0.1:{sock.getsockname()[1]}'
    app=create_http_app(root,sites,base,**({'session_factory':factory} if factory else {}))
    srv=uvicorn.Server(uvicorn.Config(app,log_level='error',access_log=False,lifespan='on',proxy_headers=False,ssl_certfile=str(certdir/'server.crt'),ssl_keyfile=str(certdir/'server.key')))
    task=asyncio.create_task(srv.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if srv.started:break
            if task.done():await task
            await asyncio.sleep(.03)
        assert srv.started;yield base
    finally:srv.should_exit=True;await asyncio.wait_for(task,10);sock.close()


def certificate(tmp_path):
    path=tmp_path/'tls'
    script=Path(__file__).resolve().parents[1]/'scripts'/'create-dev-tls.sh'
    subprocess.run(['bash',str(script),str(path)],check=True,capture_output=True)
    assert (path/'server.key').stat().st_mode & 0o777==0o600
    cert=x509.load_pem_x509_certificate((path/'server.crt').read_bytes())
    spki=cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return path,ssl.create_default_context(cafile=str(path/'server.crt')),base64.b64encode(hashlib.sha256(spki).digest()).decode()


@asynccontextmanager
async def tls_client(base,token,context):
    async with httpx.AsyncClient(verify=context,headers={'Authorization':'Bearer '+token},timeout=20,trust_env=False) as h:
        async with streamable_http_client(base+'/mcp',http_client=h) as (r,w,_):
            async with ClientSession(r,w) as c:
                await c.initialize();yield c


def test_tls_login_mcp_exact_host_and_trust(tmp_path):
    assert CHROME and os.path.isfile(CHROME)
    certdir,context,spki=certificate(tmp_path);site=make_site('docs.example.com');fixture=Fixture();root=tmp_path/'state';s=State(root);token=s.provision();s.close()
    async def run():
        async with tls_server(root,certdir,[site],fixture.session) as base:
            async with httpx.AsyncClient(trust_env=False,timeout=5) as h:
                with pytest.raises(httpx.ConnectError):await h.get(base+'/health')
            async with httpx.AsyncClient(verify=context,trust_env=False) as h:
                assert (await h.get(base+'/health')).status_code==200
                assert (await h.get(base+'/health',headers={'Host':'127.0.0.1:1'})).status_code==400
                denied=await h.post(base+'/mcp',headers={'Authorization':'Bearer '+token,'Origin':'https://evil.example.com'},json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
                assert denied.status_code==403
            async with tls_client(base,token,context) as c:
                link=(await call(c,'authenticate',website=site.origin))['login_url'];assert link.startswith(base+'/login#')
                # Synthetic-only browser test: trust exactly this ephemeral certificate's
                # SPKI, not a global ignore-errors switch. No real credentials are used.
                async with async_playwright() as pw:
                    b=await pw.chromium.launch(executable_path=CHROME,headless=True,chromium_sandbox=SANDBOX,args=['--ignore-certificate-errors-spki-list='+spki])
                    try:await login_ui(await b.new_page(),link,'alice@example.com')
                    finally:await b.close()
                assert (await call(c,'fetch',url=site.origin+'/docs/network.htm'))['text'].endswith('alice at docs.example.com')
                assert (await call(c,'logout',website=site.origin))['status']=='logged_out'
    asyncio.run(run())


@pytest.mark.skipif(os.environ.get('ISOC_RUN_LIVE_PREAUTH')!='1',reason='explicit live GET-only probe opt-in')
def test_live_stellar_login_ui_without_email_submission(tmp_path):
    import json
    from isoc_web.site_http import Site
    site=Site(**json.loads((Path(__file__).resolve().parents[1]/'config'/'sites.example.json').read_text())[0]);certdir,context,_=certificate(tmp_path)
    root=tmp_path/'state';s=State(root);token=s.provision();s.close()
    async def run():
        async with tls_server(root,certdir,[site]) as base:
            async with tls_client(base,token,context) as c:
                link=(await call(c,'authenticate',website=site.origin))['login_url']
                async with httpx.AsyncClient(verify=context,trust_env=False) as h:
                    async def post(path,token,body):return await h.post(base+path,headers={'Origin':base,'Authorization':'Bearer '+token},json=body)
                    r=await post('/handoff/redeem',link.split('#')[1],{});assert r.status_code==200
                    assert 'access' not in r.json() and 'HttpOnly' in r.headers['set-cookie'] and 'Secure' in r.headers['set-cookie']
                    r=await post('/handoff/action','unused',{'action':'view'});assert r.status_code==200
                    assert r.json()['website']==site.origin and [x['name'] for x in r.json()['fields']]==['email']
                    assert (await post('/handoff/action','unused',{'action':'cancel'})).json()['status']=='cancelled'
                    assert (await call(c,'auth_status',website=site.origin))['status']=='login_required'
    asyncio.run(run())


def test_staging_requires_oauth_and_rejects_cleartext_and_wrong_peer(tmp_path):
    import time
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from isoc_web.oauth import OAuthVerifier
    site=make_site('docs.example.com');f=Fixture();base='https://browser.example.com';issuer='https://issuer.example.com';root=tmp_path/'state'
    with pytest.raises(ValueError,match='requires trusted external OAuth'):
        create_http_app(root,[site],base,f.session,staging=True)
    assert not root.exists()
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    verifier=OAuthVerifier(issuer,base+'/mcp',key.public_key(),'test')
    app=create_http_app(root,[site],base,f.session,oauth=verifier,staging=True)
    now=int(time.time());claims={'iss':issuer,'aud':base+'/mcp','sub':'subject','client_id':'test-client','scope':'web:read','iat':now,'exp':now+120}
    token=jwt.encode(claims,key,algorithm='RS256',headers={'typ':'at+jwt','kid':'test'})
    async def run():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),base_url=base) as h:
                assert (await h.get('/health')).json()['mode']=='http-tls-staging-candidate'
                assert (await h.get('http://browser.example.com/health')).status_code==400
                assert (await h.get('/health',headers={'Host':'wrong.example.com'})).status_code==400
                meta=await h.get('/.well-known/oauth-protected-resource/mcp');assert meta.status_code==200 and meta.json()['resource']==base+'/mcp'
                assert (await h.post('/mcp',json={})).status_code==401
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),headers={'Authorization':'Bearer '+token}) as mh:
                    async with streamable_http_client(base+'/mcp',http_client=mh) as (r,w,_):
                        async with ClientSession(r,w) as c:
                            await c.initialize();link=(await call(c,'authenticate',website=site.origin))['login_url'];assert link.startswith(base+'/login#')
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('192.0.2.1',1234)),base_url=base) as h:
                assert (await h.get('/health')).status_code==403
    asyncio.run(run())
