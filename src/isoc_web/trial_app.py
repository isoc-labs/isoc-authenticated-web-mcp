"""Expiring single-subject human login trial. No MCP or OAuth server routes."""
import asyncio
import json
import os
import re
import time
from pathlib import Path
from contextlib import asynccontextmanager
from starlette.applications import Starlette
from starlette.responses import JSONResponse,HTMLResponse,Response
from starlette.routing import Route
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .app import HEADERS,LoopbackOnly
from .http_app import HTML,JS,CSS,ExactLocalTransport
from .http_service import HttpService
from .site_http import Site,SiteSession
from .state import State
from .https_transport import PublicOrigin


def create_trial(root,site,base,subject,grant_digest,lifetime,session_factory=SiteSession):
    PublicOrigin(base)
    if not re.fullmatch(r'[0-9a-f]{32}',subject) or not re.fullmatch(r'[0-9a-f]{64}',grant_digest):
        raise ValueError('invalid trial identity')
    if not 1<=lifetime<=900:raise ValueError('trial lifetime must be bounded')
    state=State(root);svc=HttpService(state,[site],base,session_factory)
    @asynccontextmanager
    async def lifespan(app):
        # One pre-authorized grant, never issue additional grants over HTTP.
        svc.grants[grant_digest]=(subject,site.origin,time.monotonic()+lifetime)
        await svc.start()
        try:yield
        finally:await svc.close()
    def bearer(r):
        if r.headers.get('origin')!=base or r.headers.get('content-type','').split(';')[0]!='application/json':raise ValueError('invalid origin')
        h=r.headers.get('authorization','')
        if not h.startswith('Bearer ') or not 10<len(h)<256:raise ValueError('invalid bearer')
        return h[7:]
    async def login(r):return HTMLResponse(HTML,headers=HEADERS)
    async def js(r):return Response(JS,media_type='application/javascript',headers=HEADERS)
    async def css(r):return Response(CSS,media_type='text/css',headers=HEADERS)
    async def redeem(r):
        try:return JSONResponse({'access':await svc.redeem(bearer(r))},headers=HEADERS)
        except Exception:return JSONResponse({'error':'login link invalid or expired'},status_code=403,headers=HEADERS)
    async def action(r):
        try:
            token=bearer(r);body=bytearray()
            async for chunk in r.stream():
                body.extend(chunk)
                if len(body)>8192:raise ValueError('request too large')
            v=json.loads(body);a=v.pop('action')
            return JSONResponse(await svc.human_action(token,a,**v),headers=HEADERS)
        except Exception:return JSONResponse({'error':'login action failed'},status_code=403,headers=HEADERS)
    app=Starlette(routes=[Route('/login',login),Route('/login.js',js),Route('/login.css',css),Route('/handoff/redeem',redeem,methods=['POST']),Route('/handoff/action',action,methods=['POST'])],lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[PublicOrigin(base).host]);app.add_middleware(LoopbackOnly);app.add_middleware(ExactLocalTransport,base=base)
    return app


def from_env():
    if os.environ.get('ISOC_SINGLE_LOGIN_TRIAL')!='1':raise RuntimeError('explicit trial required')
    p=Path(os.environ['ISOC_TRIAL_CONFIG'])
    if p.is_symlink() or p.stat().st_mode & 0o077:raise ValueError('trial config must be private')
    cfg=json.loads(p.read_text());site=Site(**cfg['site'])
    return create_trial(Path(cfg['state']),site,cfg['base'],cfg['subject'],cfg['grant_digest'],cfg['lifetime'])
