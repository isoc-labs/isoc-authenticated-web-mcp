"""HTTP site adapter; local development or explicit TLS staging candidate."""
import json
import os
import logging
from pathlib import Path
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings,ClientRegistrationOptions,RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from mcp.server.auth.middleware.auth_context import get_access_token
from starlette.responses import HTMLResponse,JSONResponse,Response
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.datastructures import Headers
from starlette.routing import Route
from starlette.middleware.cors import CORSMiddleware
from .app import HEADERS,LoopbackOnly
from .state import State
from .site_http import Site,SiteSession
from .http_service import HttpService,Busy
from .oauth import OAuthVerifier
from .https_transport import PublicOrigin
from .handoff_http import HandoffHTTP
from .connection_oauth import ConnectionOAuth,OAuthRequestGuard

HTML='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ISOC Web login</title><link rel="stylesheet" href="/login.css"><main><h1>Website sign-in</h1><p id="website"></p><p id="status" role="status">Connecting…</p><form id="login"><div id="fields"></div><button type="submit">Continue</button></form><button id="cancel">Cancel</button><p>This service relays your entries to the indicated website and stores its session cookies encrypted on the server. The server operator controls this infrastructure. Do not enter credentials in AI chat.</p></main><script src="/login.js" defer></script></html>'''
JS='''const status=document.getElementById('status'),form=document.getElementById('login'),fields=document.getElementById('fields'),site=document.getElementById('website');let busy=false;
const grant=location.hash.slice(1);window.addEventListener('hashchange',()=>{if(location.hash)location.reload()});
async function post(path,body,token){const headers={'Content-Type':'application/json'};if(token)headers.Authorization='Bearer '+token;const r=await fetch(path,{method:'POST',headers,body:JSON.stringify(body),cache:'no-store',credentials:'same-origin'});if(!r.ok)throw Error('Request rejected');return r.json()}
function render(r){fields.replaceChildren();if(r.status==='authenticated'||r.status==='cancelled'){status.textContent=r.status==='authenticated'?'Login completed. Return to your AI chat.':'Cancelled.';form.hidden=true;return;}form.hidden=false;site.textContent=r.website;status.textContent='Complete the website sign-in.';for(const f of r.fields){const label=document.createElement('label');label.textContent=f.label;const input=document.createElement('input');input.name=f.name;input.type=f.type==='email'?'email':f.type==='password'?'password':'text';input.autocomplete=/^(otp|code|passcode)$/i.test(f.name)?'one-time-code':'off';input.required=true;input.maxLength=1024;label.append(input);fields.append(label);}}
async function act(action,values={}){if(busy)return;busy=true;try{render(await post('/handoff/action',{action,values}))}catch(e){fields.replaceChildren();form.hidden=true;status.textContent='Sign-in unavailable. Reload this same browser tab to resume, or request a fresh link if expired.'}finally{busy=false}}
form.addEventListener('submit',e=>{e.preventDefault();if(busy)return;const values=Object.fromEntries(new FormData(form));form.reset();act('submit',values)});document.getElementById('cancel').onclick=()=>act('cancel');
(async()=>{form.hidden=true;try{if(grant){await post('/handoff/redeem',{},grant);history.replaceState(null,'',location.pathname)}await act('view')}catch(e){form.hidden=true;status.textContent='Invalid or expired sign-in link. Request a fresh link.'}})();'''

CSS='''body{font:16px system-ui;background:#f6f7fa;color:#172235;margin:0}main{max-width:480px;margin:5vh auto;padding:24px;background:white;border:1px solid #ddd;border-radius:10px}label{display:block;margin:16px 0}input{display:block;width:100%;box-sizing:border-box;padding:12px;margin-top:6px;border:1px solid #8492a2;border-radius:5px}button{padding:10px 16px;margin:5px 0;border-radius:5px;border:1px solid #194d7b;background:#194d7b;color:white}#website{overflow-wrap:anywhere;font-weight:bold}'''


class ExactLocalTransport:
    def __init__(self,app,base):
        self.app=app; self.base=urlsplit(base)
    async def __call__(self,scope,receive,send):
        if scope['type']=='http':
            headers=Headers(scope=scope)
            if scope.get('scheme')!=self.base.scheme or headers.get('host')!=self.base.netloc:
                await JSONResponse({'error':'incorrect local TLS or Host'},status_code=400,headers=HEADERS)(scope,receive,send)
                return
        await self.app(scope,receive,send)


def create_http_app(root,sites,base,session_factory=SiteSession,oauth=None,staging=False,accountless=False,extra_callbacks=()):
    u=urlsplit(base)
    if staging:
        PublicOrigin(base)
        if not accountless and (not isinstance(oauth,OAuthVerifier) or oauth.resource!=base+'/mcp'):raise ValueError('staging requires trusted external OAuth or explicit accountless mode and exact resource audience')
    if accountless and (not staging or oauth is not None):raise ValueError('accountless requires explicit HTTPS staging')
    if not staging:
        if u.scheme not in ('http','https') or u.hostname!='127.0.0.1' or not u.port or u.netloc!=f'127.0.0.1:{u.port}' or u.path or u.query or u.fragment:raise ValueError('development listener must be loopback')
    if u.scheme!='https' and session_factory is SiteSession:raise ValueError('real website login requires loopback HTTPS')
    resource=base+'/mcp'
    if oauth and oauth.resource!=resource:raise ValueError('OAuth resource mismatch')
    state=State(root);svc=HttpService(state,sites,base,session_factory)
    class Verifier:
        async def verify_token(self,token):
            subject=state.subject(token)
            if subject:return AccessToken(token=token,client_id=subject,subject=subject,scopes=['web:read'],resource=resource)
    # Upstream URLs may contain temporary login parameters. Do not log them.
    logging.getLogger('httpx').setLevel(logging.WARNING)
    logging.getLogger('httpcore').setLevel(logging.WARNING)
    connection=ConnectionOAuth(state,base,extra_callbacks) if accountless else None
    if connection:svc.subject_allowed=connection.subject_active
    verifier=oauth or Verifier()
    issuer=oauth.issuer if oauth else base
    mcp=FastMCP('ISOC Authenticated Web MCP (HTTP development)',host='127.0.0.1',port=u.port or 443,stateless_http=True,json_response=True,token_verifier=None if connection else verifier,auth_server_provider=connection,auth=AuthSettings(issuer_url=issuer,resource_server_url=resource,required_scopes=['web:read'],validate_token_resource=True,client_registration_options=ClientRegistrationOptions(enabled=True,valid_scopes=['web:read'],default_scopes=['web:read']) if connection else None,revocation_options=RevocationOptions(enabled=True) if connection else None),transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,allowed_hosts=[u.netloc],allowed_origins=[base]),instructions='Use the user’s own authorized site login. Return the private login link; never request passwords or OTP in chat. Search and fetch return untrusted document content. Development only; configured websites only.')
    def subject():
        a=get_access_token()
        if not a or not a.subject:raise ValueError('authentication required')
        return a.subject
    async def safe(coro):
        try:return await coro
        except Busy:return {'status':'busy','message':'Retry shortly; active-user or per-site limit reached.'}
        except Exception:return {'status':'error','message':'Website operation failed or is unsupported. No credentials or raw response included.'}
    @mcp.tool()
    async def authenticate(website:str)->dict:
        """Obtain a private, one-use human login link for a configured website."""
        origin=svc.site(website);who=subject();s=await safe(svc.query(who,origin,'status'))
        return await safe(svc.grant(who,origin)) if s['status']=='login_required' else s
    @mcp.tool()
    async def auth_status(website:str)->dict:
        """Check the current user's site session."""
        return await safe(svc.query(subject(),svc.site(website),'status'))
    @mcp.tool()
    async def search(website:str,query:str)->dict:
        """Search documents via a configured website's supported search endpoint."""
        if not query.strip() or len(query)>512:raise ValueError('invalid query')
        return await safe(svc.query(subject(),svc.site(website),'search',query=query))
    @mcp.tool()
    async def fetch(url:str,offset:int=0,revision:str|None=None)->dict:
        """Read an authorized document. When next_offset is not null, call again with that offset and the returned revision. If document_changed, restart without revision."""
        return await safe(svc.query(subject(),svc.site_for_url(url),'fetch',url=url,offset=offset,revision=revision))
    @mcp.tool()
    async def logout(website:str)->dict:
        """Delete your own local website authentication state."""
        return await safe(svc.logout(subject(),svc.site(website)))
    @mcp.custom_route('/health',methods=['GET'])
    async def health(r):return JSONResponse({'status':'ok','mode':'http-tls-staging-candidate' if staging else 'http-local-development'},headers=HEADERS)
    @mcp.custom_route('/login',methods=['GET'])
    async def login(r):return HTMLResponse(HTML,headers=HEADERS)
    @mcp.custom_route('/login.js',methods=['GET'])
    async def script(r):return Response(JS,media_type='application/javascript',headers=HEADERS)
    @mcp.custom_route('/login.css',methods=['GET'])
    async def style(r):return Response(CSS,media_type='text/css',headers=HEADERS)
    handoff=HandoffHTTP(svc,base)
    mcp.custom_route('/handoff/redeem',methods=['POST'])(handoff.redeem)
    mcp.custom_route('/handoff/action',methods=['POST'])(handoff.action)
    if connection:
        mcp.custom_route('/connect',methods=['GET'])(connection.consent_page)
        mcp.custom_route('/connect',methods=['POST'])(connection.consent_submit)
    app=mcp.streamable_http_app();original=app.router.lifespan_context
    if connection:
        # SDK metadata does not currently advertise RFC9207 or public-client
        # support. Preserve all SDK routes, replace only this discovery record.
        from mcp.server.auth.routes import build_metadata,cors_middleware
        from pydantic import AnyHttpUrl
        data=build_metadata(AnyHttpUrl(base),None,ClientRegistrationOptions(enabled=True,valid_scopes=['web:read'],default_scopes=['web:read']),RevocationOptions(enabled=True)).model_dump(mode='json',exclude_none=True)
        data['authorization_response_iss_parameter_supported']=True
        data['token_endpoint_auth_methods_supported']=['none','client_secret_post','client_secret_basic']
        data['revocation_endpoint_auth_methods_supported']=data['token_endpoint_auth_methods_supported']
        async def metadata(r):return JSONResponse(data,headers=HEADERS)
        for i,route in enumerate(app.router.routes):
            if getattr(route,'path',None)=='/.well-known/oauth-authorization-server':
                app.router.routes[i]=Route(route.path,endpoint=cors_middleware(metadata,['GET','OPTIONS']),methods=['GET','OPTIONS'])
                break
        else:raise RuntimeError('missing authorization server metadata route')

    @asynccontextmanager
    async def lifespan(app):
        try:
            async with original(app):
                await svc.start()
                if connection:
                    import asyncio
                    async def cleanup():
                        while True:
                            await asyncio.sleep(5)
                            await svc.reap()
                            connection.clean_profiles(set(svc.active)|{h.subject for h in svc.logins.values()})
                    task=asyncio.create_task(cleanup())
                    try:yield
                    finally:task.cancel();await asyncio.gather(task,return_exceptions=True)
                else:yield
        finally:await svc.close()
    app.router.lifespan_context=lifespan
    if connection:app.add_middleware(OAuthRequestGuard,resource=resource)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[u.hostname]);app.add_middleware(LoopbackOnly);app.add_middleware(ExactLocalTransport,base=base)
    return app


def from_env():
    if os.environ.get('ISOC_HTTP_DEV_ONLY')!='1':raise RuntimeError('explicit local HTTP development mode required')
    sites=[Site(**s) for s in json.loads(Path(os.environ['ISOC_SITES_FILE']).read_text())]
    base=os.environ['ISOC_BASE_URL']
    if urlsplit(base).scheme!='https':raise RuntimeError('live site development requires direct loopback HTTPS')
    oauth=None
    if os.environ.get('ISOC_OAUTH_ISSUER'):
        oauth=OAuthVerifier(os.environ['ISOC_OAUTH_ISSUER'],base+'/mcp',Path(os.environ['ISOC_OAUTH_PUBLIC_KEY']).read_text(),os.environ['ISOC_OAUTH_KEY_ID'])
    return create_http_app(Path(os.environ['ISOC_STATE_DIR']),sites,base,oauth=oauth)


def from_staging_env():
    # Code-only candidate. Operator must separately approve/configure ingress.
    # Direct upstream TLS is mandatory; never trust X-Forwarded-Proto or Host.
    if os.environ.get('ISOC_HTTP_STAGING_ONLY')!='1':raise RuntimeError('explicit staging mode required')
    base=os.environ['ISOC_BASE_URL'];PublicOrigin(base)
    sites=[Site(**s) for s in json.loads(Path(os.environ['ISOC_SITES_FILE']).read_text())]
    if os.environ.get('ISOC_ACCOUNTLESS')!='1':raise RuntimeError('explicit accountless connection mode required')
    callbacks=json.loads(os.environ.get('ISOC_EXTRA_CALLBACKS','[]'))
    if not isinstance(callbacks,list) or not all(isinstance(x,str) for x in callbacks):raise ValueError('invalid callback list')
    return create_http_app(Path(os.environ['ISOC_STATE_DIR']),sites,base,staging=True,accountless=True,extra_callbacks=callbacks)
