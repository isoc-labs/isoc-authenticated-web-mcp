"""Opt-in local Keycloak OAuth authorization-code/PKCE interoperability probe.

Uses only synthetic test realm credentials from a private local realm import.
Never prints tokens, secrets, codes or authentication response bodies.
"""
import asyncio
import base64
import hashlib
import json
import secrets
import ssl
import sys
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit
import httpx
import jwt
from html.parser import HTMLParser
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from isoc_web.oauth import OAuthVerifier
from isoc_web.http_app import create_http_app
from isoc_web.site_http import Site

BASE='https://127.0.0.1:18643'
ISSUER=BASE+'/realms/isoc-poc'
RESOURCE='https://browser.isoc.ooo/mcp'
CLIENT='isoc-poc-client'
REDIRECT='http://127.0.0.1:18644/callback'


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__();self.action=None
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag=='form' and d.get('id')=='kc-form-login':
            self.action=d.get('action')


async def main(root):
    context=ssl.create_default_context(cafile=str(root/'tls/server.crt'))
    realm=json.loads((root/'keycloak/data/import/isoc-poc-realm.json').read_text())
    assert realm['realm']=='isoc-poc'
    async with httpx.AsyncClient(verify=context,trust_env=False,follow_redirects=False,timeout=8) as h:
        meta=(await h.get(ISSUER+'/.well-known/openid-configuration')).json()
        assert meta['issuer']==ISSUER and 'S256' in meta['code_challenge_methods_supported']
        for k in ('authorization_endpoint','token_endpoint','jwks_uri'):
            assert meta[k].startswith(ISSUER+'/')
        jwks=(await h.get(meta['jwks_uri'])).json()
        async def issue(user,negative=None):
            h.cookies.clear()
            verifier=secrets.token_urlsafe(48)
            challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
            state=secrets.token_urlsafe(24)
            params={'client_id':CLIENT,'response_type':'code','redirect_uri':REDIRECT,'scope':'openid web:read','state':state,'code_challenge':challenge,'code_challenge_method':'S256','resource':RESOURCE}
            r=await h.get(meta['authorization_endpoint'],params=params);assert r.status_code==200
            parser=LoginForm();parser.feed(r.text);assert parser.action
            action=urljoin(str(r.url),parser.action);assert action.startswith(ISSUER+'/login-actions/')
            r=await h.post(action,data={'username':user['username'],'password':user['credentials'][0]['value']})
            assert r.status_code in (302,303),f'login status={r.status_code}'
            dest=urlsplit(r.headers['location']);expected=urlsplit(REDIRECT)
            assert (dest.scheme,dest.netloc,dest.path)==(expected.scheme,expected.netloc,expected.path)
            q=parse_qs(dest.query);assert q['state']==[state] and q.get('iss',[ISSUER])==[ISSUER]
            form={'grant_type':'authorization_code','client_id':CLIENT,'redirect_uri':REDIRECT,'code':q['code'][0],'code_verifier':verifier,'resource':RESOURCE}
            if negative=='pkce':
                form['code_verifier']=secrets.token_urlsafe(48)
                assert (await h.post(meta['token_endpoint'],data=form)).status_code==400
                return None
            r=await h.post(meta['token_endpoint'],data=form);assert r.status_code==200,f'token status={r.status_code}'
            tokens=r.json()
            # A redeemed authorization code cannot be exchanged again.
            if negative=='replay':
                assert (await h.post(meta['token_endpoint'],data=form)).status_code==400
            return tokens
        issued=[await issue(u) for u in realm['users']]
        verifier=None;subjects=[]
        for tokens in issued:
            access=tokens['access_token'];header=jwt.get_unverified_header(access)
            key=next(x for x in jwks['keys'] if x['kid']==header['kid'])
            public=jwt.PyJWK.from_dict(key).key
            verifier=OAuthVerifier(ISSUER,RESOURCE,public,header['kid'])
            checked=await verifier.verify_token(access)
            print('REAL_ACCESS_TOKEN_VALID=',bool(checked),'typ=',header.get('typ'),flush=True)
            if not checked:
                claims=jwt.decode(access,options={'verify_signature':False})
                print('CLAIM_DIAGNOSTIC', {'missing':sorted(set(('iss','sub','aud','exp','iat','client_id','scope'))-claims.keys()),'aud':claims.get('aud'),'scope':claims.get('scope'),'issuer_matches':claims.get('iss')==ISSUER,'client_matches':claims.get('client_id')==CLIENT},flush=True)
            assert checked and checked.client_id==CLIENT
            subjects.append(checked.subject)
            assert await verifier.verify_token(tokens['id_token']) is None
        assert len(set(subjects))==2
        print('TWO_SUBJECT_ISOLATION=PASS; ID_TOKEN=DENIED',flush=True)
        site=Site('https://docs.example.com','/auth/login','/auth/','/docs/home.htm','/docs/','Private docs')
        app=create_http_app(root/'mcp-test-state',[site],RESOURCE.removesuffix('/mcp'),oauth=verifier,staging=True)
        async with app.router.lifespan_context(app):
            for tokens in issued:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('127.0.0.1',1234)),headers={'Authorization':'Bearer '+tokens['access_token']}) as mh:
                    async with streamable_http_client(RESOURCE,http_client=mh) as (r,w,_):
                        async with ClientSession(r,w) as c:
                            await c.initialize()
                            assert len((await c.list_tools()).tools)==5
                            result=await c.call_tool('auth_status',{'website':site.origin})
                            value=result.structuredContent or json.loads(result.content[0].text)
                            assert not result.isError and value['status']=='login_required'
        print('REAL_KEYCLOAK_TOKEN_TO_MCP=PASS',flush=True)
        # Fresh code flow for refresh avoids relying on the replayed code's session.
        tokens=await issue(realm['users'][0])
        original=await verifier.verify_token(tokens['access_token'])
        r=await h.post(meta['token_endpoint'],data={'grant_type':'refresh_token','client_id':CLIENT,'refresh_token':tokens['refresh_token'],'resource':RESOURCE})
        assert r.status_code==200
        renewed=await verifier.verify_token(r.json()['access_token'])
        assert renewed and original and renewed.subject==original.subject
        print('REFRESH_STABLE_SUBJECT=PASS',flush=True)
        await issue(realm['users'][0],negative='pkce')
        await issue(realm['users'][1],negative='replay')
        print('WRONG_PKCE=DENIED; CODE_REPLAY=DENIED',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('usage: probe_keycloak.py PRIVATE_LOCAL_POC_ROOT')
    asyncio.run(main(Path(sys.argv[1])))
