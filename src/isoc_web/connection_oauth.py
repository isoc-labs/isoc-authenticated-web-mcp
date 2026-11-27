"""Accountless, consent-based OAuth for a single MCP resource.

The SDK implements OAuth request validation and PKCE. This provider stores
random connection capabilities, not human identities. No external IdP.
"""
import html
import re
import secrets
import time
from urllib.parse import urlsplit, urlencode, parse_qs
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, RefreshToken,
    RegistrationError, AuthorizeError, TokenError, construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import AnyHttpUrl
from .app import HEADERS

SCOPE='web:read'
ACCESS_TTL=900
CONNECTION_TTL=30*86400
CONSENT_TTL=300
CODE_TTL=90
# DCR is available to supported callbacks, not arbitrary redirect targets.
# Other clients require verified exact callbacks in operator configuration.
CHATGPT_CALLBACK=re.compile(r'https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,200}\Z')
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}\Z')


class ConnectionOAuth:
    def __init__(self,state,base,extra_callbacks=()):
        self.state=state;self.db=state.db;self.issuer=base;self.resource=base+'/mcp'
        self.issuer_metadata=str(AnyHttpUrl(base))
        self.extra_callbacks=frozenset(extra_callbacks)
        for url in self.extra_callbacks:
            u=urlsplit(url)
            if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.query or '*' in url:
                raise ValueError('exact HTTPS client callback required')
        self.pending={}
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS oauth_clients(id TEXT PRIMARY KEY, encrypted BLOB NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS oauth_codes(digest TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS oauth_connections(subject TEXT PRIMARY KEY, client TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS oauth_tokens(digest TEXT PRIMARY KEY, subject TEXT NOT NULL, kind TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS oauth_token_subject ON oauth_tokens(subject);
        """)
        self.db.commit()

    def callback_allowed(self,uri):
        return bool(CHATGPT_CALLBACK.fullmatch(uri) or uri=='https://chatgpt.com/connector_platform_oauth_redirect' or uri in self.extra_callbacks)

    def prune(self):
        now=int(time.time())
        self.pending={k:v for k,v in self.pending.items() if v[2]>now}
        with self.db:
            self.db.execute('DELETE FROM oauth_codes WHERE expires<=?',(now,))
            self.db.execute('DELETE FROM oauth_tokens WHERE expires<=?',(now,))
            # expired connection records remain as tombstones until local
            # profile cleanup; never grant access based on a client ID.
            self.db.execute('DELETE FROM oauth_clients WHERE expires<=? AND NOT EXISTS (SELECT 1 FROM oauth_connections c WHERE c.client=oauth_clients.id AND c.expires>?)',(now,now))

    async def get_client(self,client_id):
        row=self.db.execute('SELECT encrypted FROM oauth_clients WHERE id=? AND expires>?',(client_id,int(time.time()))).fetchone()
        if row:return OAuthClientInformationFull.model_validate_json(self.state.crypto.decrypt(row[0]))

    async def register_client(self,client_info):
        self.prune()
        if not client_info.redirect_uris or len(client_info.redirect_uris)>4 or not all(self.callback_allowed(str(u)) for u in client_info.redirect_uris):
            raise RegistrationError('invalid_redirect_uri','Unsupported client callback.')
        if (client_info.token_endpoint_auth_method not in ('none','client_secret_post','client_secret_basic')
            or set(client_info.grant_types)!= {'authorization_code','refresh_token'}
            or set(client_info.response_types)!= {'code'}
            or set((client_info.scope or '').split())!={SCOPE}):
            raise RegistrationError('invalid_client_metadata','Only authorization code, refresh and web:read are supported.')
        # Retain only the fields required for OAuth. Never fetch metadata URLs.
        clean=OAuthClientInformationFull(client_id=client_info.client_id,client_secret=client_info.client_secret,
            client_id_issued_at=client_info.client_id_issued_at,client_secret_expires_at=client_info.client_secret_expires_at,
            redirect_uris=client_info.redirect_uris,token_endpoint_auth_method=client_info.token_endpoint_auth_method,
            grant_types=client_info.grant_types,response_types=client_info.response_types,scope=SCOPE)
        with self.db:
            if self.db.execute('SELECT count(*) FROM oauth_clients').fetchone()[0]>=200:
                raise RegistrationError('invalid_client_metadata','Connection registration capacity reached.')
            self.db.execute('INSERT INTO oauth_clients VALUES (?,?,?)',(clean.client_id,self.state.crypto.encrypt(clean.model_dump_json().encode()),int(time.time())+90*86400))

    async def authorize(self,client,params):
        self.prune()
        if (params.resource not in (None,self.resource) or set(params.scopes or [SCOPE])!={SCOPE}
            or not TOKEN.fullmatch(params.code_challenge) or not self.callback_allowed(str(params.redirect_uri))
            or (params.state is not None and len(params.state)>1024)):
            raise AuthorizeError('invalid_request','Invalid connection request.')
        if len(self.pending)>=80:raise AuthorizeError('temporarily_unavailable','Try again later.')
        request=secrets.token_urlsafe(32)
        self.pending[self.state.digest(request)]=(client.client_id,params,int(time.time())+CONSENT_TTL,None)
        return self.issuer+'/connect?'+urlencode({'request':request})

    def consent(self,request):
        self.prune()
        if not TOKEN.fullmatch(request):return None
        return self.pending.get(self.state.digest(request))

    async def consent_page(self,r):
        request=r.query_params.get('request','')
        row=self.consent(request)
        if not row:return HTMLResponse('Connection request expired.',status_code=400,headers=HEADERS)
        # Same request may reload in its own browser. Do not transfer ownership.
        key=self.state.digest(request);cookie_name='__Host-isoc-connect-'+key[:16]
        browser=r.cookies.get(cookie_name,'')
        if row[3] is None:
            browser=secrets.token_urlsafe(32);self.pending[key]=(*row[:3],self.state.digest(browser))
        elif not secrets.compare_digest(row[3],self.state.digest(browser)):
            return HTMLResponse('Connection request unavailable. Start a new connection.',status_code=403,headers=HEADERS)
        callback=html.escape(urlsplit(str(row[1].redirect_uri)).hostname or '')
        page=f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect ISOC Web MCP</title><link rel="stylesheet" href="/login.css"><main><h1>Connect ISOC Web MCP</h1><p>Return to: <strong>{callback}</strong></p><p>No account, email, password or Google login is required to connect. A random private connection token lets this AI connection reuse its own website sessions.</p><p>When you choose to sign in to a website later, this service relays your entries to that site and stores its session cookies encrypted on the server. The server operator controls this infrastructure. Website logout removes the local saved session. Do not enter credentials in AI chat.</p><form method="post" action="/connect"><input type="hidden" name="request" value="{request}"><button name="decision" value="approve">Connect</button> <button name="decision" value="deny">Cancel</button></form></main></html>"""
        headers={**HEADERS,'Content-Security-Policy':HEADERS['Content-Security-Policy'].replace("form-action 'none'","form-action 'self'")}
        resp=HTMLResponse(page,headers=headers)
        resp.set_cookie(cookie_name,browser,max_age=CONSENT_TTL,path='/',secure=True,httponly=True,samesite='strict')
        return resp

    async def consent_submit(self,r):
        if r.headers.get('origin')!=self.issuer:return JSONResponse({'error':'invalid_origin'},status_code=403,headers=HEADERS)
        data=await r.form();request=str(data.get('request',''));decision=data.get('decision')
        row=self.consent(request)
        if not row or decision not in ('approve','deny'):return JSONResponse({'error':'invalid_request'},status_code=400,headers=HEADERS)
        key=self.state.digest(request);cookie_name='__Host-isoc-connect-'+key[:16]
        browser=r.cookies.get(cookie_name,'')
        if not row[3] or not secrets.compare_digest(row[3],self.state.digest(browser)):
            return JSONResponse({'error':'invalid_request'},status_code=403,headers=HEADERS)
        client,params,_,_=self.pending.pop(key)
        if decision=='deny':
            redirect=construct_redirect_uri(str(params.redirect_uri),error='access_denied',state=params.state,iss=self.issuer_metadata)
        else:
            code=secrets.token_urlsafe(32)
            record=AuthorizationCode(code='',client_id=client,scopes=[SCOPE],expires_at=int(time.time())+CODE_TTL,
                code_challenge=params.code_challenge,redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,resource=self.resource,subject=secrets.token_hex(16))
            with self.db:self.db.execute('INSERT INTO oauth_codes VALUES (?,?,?)',(self.state.digest(code),record.model_dump_json(),int(record.expires_at)))
            redirect=construct_redirect_uri(str(params.redirect_uri),code=code,state=params.state,iss=self.issuer_metadata)
        resp=RedirectResponse(redirect,status_code=303,headers=HEADERS)
        resp.delete_cookie(cookie_name,path='/',secure=True,httponly=True,samesite='strict')
        return resp

    async def load_authorization_code(self,client,authorization_code):
        if not TOKEN.fullmatch(authorization_code):return None
        row=self.db.execute('SELECT data FROM oauth_codes WHERE digest=? AND expires>?',(self.state.digest(authorization_code),int(time.time()))).fetchone()
        if row:
            record=AuthorizationCode.model_validate_json(row[0])
            if record.client_id==client.client_id:return record.model_copy(update={'code':authorization_code})

    def issue(self,subject,expires):
        access=secrets.token_urlsafe(32);refresh=secrets.token_urlsafe(32);now=int(time.time())
        ttl=min(ACCESS_TTL,expires-now)
        if ttl<=0:raise TokenError('invalid_grant','Connection expired.')
        self.db.executemany('INSERT INTO oauth_tokens VALUES (?,?,?,?)',[(self.state.digest(access),subject,'access',now+ttl),(self.state.digest(refresh),subject,'refresh',expires)])
        return OAuthToken(access_token=access,refresh_token=refresh,expires_in=ttl,scope=SCOPE,token_type='Bearer')

    async def exchange_authorization_code(self,client,authorization_code):
        code=authorization_code
        now=int(time.time());expiry=now+CONNECTION_TTL
        with self.db:
            deleted=self.db.execute('DELETE FROM oauth_codes WHERE digest=? AND expires>?',(self.state.digest(code.code),now)).rowcount
            if deleted!=1 or code.client_id!=client.client_id or code.resource!=self.resource:raise TokenError('invalid_grant','Code unavailable.')
            self.db.execute('INSERT INTO oauth_connections VALUES (?,?,?)',(code.subject,client.client_id,expiry))
            return self.issue(code.subject,expiry)

    def lookup(self,token,kind):
        if not TOKEN.fullmatch(token):return None
        return self.db.execute('SELECT t.subject,c.client,t.expires,c.expires FROM oauth_tokens t JOIN oauth_connections c ON t.subject=c.subject WHERE t.digest=? AND t.kind=? AND t.expires>? AND c.expires>?',(self.state.digest(token),kind,int(time.time()),int(time.time()))).fetchone()

    async def load_access_token(self,token):
        row=self.lookup(token,'access')
        if row:return AccessToken(token=token,subject=row[0],client_id=row[1],scopes=[SCOPE],expires_at=row[2],resource=self.resource)

    async def load_refresh_token(self,client,refresh_token):
        row=self.lookup(refresh_token,'refresh')
        if row and row[1]==client.client_id:return RefreshToken(token=refresh_token,subject=row[0],client_id=row[1],scopes=[SCOPE],expires_at=row[2],resource=self.resource)

    async def exchange_refresh_token(self,client,refresh_token,scopes):
        with self.db:
            row=self.lookup(refresh_token.token,'refresh')
            if not row or row[1]!=client.client_id or set(scopes)!={SCOPE}:raise TokenError('invalid_grant','Refresh unavailable.')
            self.db.execute('DELETE FROM oauth_tokens WHERE subject=?',(row[0],))
            return self.issue(row[0],row[3])

    async def revoke_token(self,token):
        with self.db:
            self.db.execute('UPDATE oauth_connections SET expires=0 WHERE subject=? AND client=?',(token.subject,token.client_id))
            self.db.execute('DELETE FROM oauth_tokens WHERE subject=?',(token.subject,))

    def subject_active(self,subject):
        return self.db.execute('SELECT 1 FROM oauth_connections WHERE subject=? AND expires>?',(subject,int(time.time()))).fetchone() is not None

    def clean_profiles(self,active):
        # Preserve profiles for live connections; never touch unrelated trial
        # identities. In-flight operations must finish before profile removal.
        now=int(time.time())
        rows=self.db.execute('SELECT subject FROM oauth_connections WHERE expires<=?',(now,)).fetchall()
        with self.db:
            for (subject,) in rows:
                if subject in active:continue
                for p in self.state.root.glob(subject+'-*.profile'):p.unlink(missing_ok=True)
                self.db.execute('DELETE FROM oauth_tokens WHERE subject=?',(subject,))
                self.db.execute('DELETE FROM oauth_connections WHERE subject=?',(subject,))
        self.prune()


class OAuthRequestGuard:
    """Bound public OAuth inputs, reject duplicate fields and foreign resource."""
    def __init__(self,app,resource):
        self.app=app;self.resource=resource
    async def __call__(self,scope,receive,send):
        if scope['type']!='http' or scope['path'] not in ('/authorize','/token','/register','/revoke','/connect'):
            return await self.app(scope,receive,send)
        async def error(status=400):
            await JSONResponse({'error':'invalid_request'},status_code=status,headers=HEADERS)(scope,receive,send)
        if len(scope.get('query_string',b''))>8192:return await error(413)
        if scope['method']=='GET':
            try:q=parse_qs(scope.get('query_string',b'').decode(),keep_blank_values=True,max_num_fields=32)
            except (ValueError,UnicodeError):return await error()
            if any(len(v)!=1 for v in q.values()) or ('resource'in q and q['resource']!=[self.resource]):return await error()
            return await self.app(scope,receive,send)
        if scope['method']!='POST':return await self.app(scope,receive,send)
        body=bytearray()
        while True:
            msg=await receive()
            if msg['type']!='http.request':return
            body.extend(msg.get('body',b''))
            if len(body)>16384:return await error(413)
            if not msg.get('more_body'):break
        if scope['path']!='/register':
            headers=dict(scope['headers'])
            if headers.get(b'content-type',b'').split(b';')[0]!=b'application/x-www-form-urlencoded':return await error()
            try:q=parse_qs(body.decode(),keep_blank_values=True,max_num_fields=32)
            except (ValueError,UnicodeError):return await error()
            if any(len(v)!=1 for v in q.values()) or ('resource'in q and q['resource']!=[self.resource]):return await error()
            if scope['path']=='/token' and q.get('grant_type')==['authorization_code'] and not re.fullmatch(r'[A-Za-z0-9._~-]{43,128}',q.get('code_verifier',[''])[0]):return await error()
        sent=False
        async def replay():
            nonlocal sent
            if sent:return await receive()
            sent=True;return {'type':'http.request','body':bytes(body),'more_body':False}
        await self.app(scope,replay,send)
