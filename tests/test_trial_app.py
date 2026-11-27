import asyncio
import secrets
import httpx
from isoc_web.state import State
from isoc_web.trial_app import create_trial
from test_public_http import Fixture,make_site


def test_single_login_trial_no_mcp_and_grant_bound_to_user(tmp_path):
    site=make_site('docs.example.com');f=Fixture();base='https://browser.example.com';subject=secrets.token_hex(16);grant=secrets.token_urlsafe(32);root=tmp_path/'state'
    app=create_trial(root,site,base,subject,State.digest(grant),60,f.session)
    async def run():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),base_url=base) as h:
                async def post(path,token,body,origin=base):return await h.post(path,headers={'Origin':origin,'Authorization':'Bearer '+token},json=body)
                assert (await h.get('/mcp')).status_code==404
                assert (await h.get('/.well-known/oauth-protected-resource/mcp')).status_code==404
                assert (await post('/handoff/redeem','bad-token-000000',{})).status_code==403
                assert (await post('/handoff/redeem',grant,{},'https://evil.example.com')).status_code==403
                r=await post('/handoff/redeem',grant,{});assert r.status_code==200;assert 'access' not in r.json();token='unused'
                assert all(x in r.headers['set-cookie'] for x in ('HttpOnly','Secure','SameSite=strict','__Host-isoc-login'))
                assert (await post('/handoff/redeem',grant,{})).status_code==200
                # Same grant without its matching cookie remains unusable.
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),base_url=base) as foreign:
                    assert (await foreign.post('/handoff/redeem',headers={'Origin':base,'Authorization':'Bearer '+grant},json={})).status_code==403
                assert (await post('/handoff/action',token,{'action':'view'})).json()['fields'][0]['name']=='email'
                assert (await post('/handoff/action',token,{'action':'submit','values':{'email':'alice@example.com'}})).json()['fields'][0]['name']=='code'
                # The in-app browser may restore the original URL with its fragment.
                assert (await post('/handoff/redeem',grant,{})).status_code==200
                assert (await post('/handoff/redeem','different-invalid-grant',{})).status_code==403
                assert (await post('/handoff/action',token,{'action':'view'})).json()['fields'][0]['name']=='code'
                # A fresh HTTP client with only the protected cookie can resume.
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),base_url=base,cookies=h.cookies) as resumed:
                    assert (await resumed.post('/handoff/action',headers={'Origin':base},json={'action':'view'})).json()['fields'][0]['name']=='code'
                    assert (await resumed.post('/handoff/action',headers={'Origin':base},json={'action':'submit','values':{'code':'123456'}})).json()['status']=='authenticated'
                    assert not resumed.cookies
                assert (await post('/handoff/action',token,{'action':'view'})).status_code==403
        s=State(root);assert s.load(subject,site.origin)['kind']=='http-v1';s.close()
    asyncio.run(run())
