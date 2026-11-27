"""HTTP-only per-subject/site service with one-use human login grants."""
import asyncio
import secrets
import time
from dataclasses import dataclass
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from .state import State
from .site_http import SiteSession


@dataclass
class Login:
    subject:str
    site:str
    session:SiteSession
    form:tuple
    expires:float
    grant_digest:str


LOGIN_SESSION_SECONDS=900


class Busy(ValueError):pass


class HttpService:
    def __init__(self,state,sites,base,session_factory=SiteSession):
        self.state=state;self.sites={s.origin:s for s in sites};self.base=base;self.factory=session_factory
        if not self.sites:raise ValueError('at least one configured site required')
        self.grants={};self.logins={};self.active={};self.pending=set();self.reaper=None;self.subject_allowed=lambda subject:True

    def site(self,website):
        origin=website.rstrip('/')
        if origin not in self.sites:raise ValueError('website not configured')
        return origin

    def site_for_url(self,url):
        u=urlsplit(url);origin=self.site(f'{u.scheme}://{u.netloc}')
        if not self.sites[origin].is_doc(url):raise ValueError('document URL not permitted')
        return origin

    @asynccontextmanager
    async def operation(self,subject,origin):
        if not self.subject_allowed(subject):raise ValueError('connection expired or revoked')
        # Admission is synchronous before the first await; single ASGI process.
        living={h.subject for h in self.logins.values()}|set(self.active)
        if subject not in living and len(living)>=20:raise Busy('20 active users; retry shortly')
        key=(subject,origin)
        if key in self.pending or subject in self.active:raise Busy('operation already active for this site; retry shortly')
        self.pending.add(key);self.active[subject]=self.active.get(subject,0)+1
        try:yield
        finally:
            self.pending.discard(key);self.active[subject]-=1
            if not self.active[subject]:del self.active[subject]

    async def reap(self):
        now=time.monotonic()
        self.grants={k:v for k,v in self.grants.items() if v[2]>now and self.subject_allowed(v[0])}
        for key,h in list(self.logins.items()):
            if (h.expires<=now or not self.subject_allowed(h.subject)) and (h.subject,h.site) not in self.pending:
                self.logins.pop(key,None);await h.session.close()

    async def start(self):
        async def loop():
            while True:
                await asyncio.sleep(5);await self.reap()
        self.reaper=asyncio.create_task(loop())

    async def grant(self,subject,origin):
        self.site(origin)
        async with self.operation(subject,origin):
            await self.reap()
            for k,h in list(self.logins.items()):
                if h.subject==subject and h.site==origin:
                    self.logins.pop(k);await h.session.close()
            self.grants={k:v for k,v in self.grants.items() if v[:2]!=(subject,origin)}
            if len(self.grants)>=40:raise Busy('login links at capacity; retry shortly')
            token=secrets.token_urlsafe(32);self.grants[State.digest(token)]=(subject,origin,time.monotonic()+300)
            return {'status':'login_required','login_url':self.base+'/login#'+token,'expires_in_seconds':300}

    async def redeem(self,token):
        await self.reap();key=State.digest(token);g=self.grants.get(key)
        if not g:raise ValueError('invalid or expired login link')
        subject,origin,_=g
        async with self.operation(subject,origin):
            if self.grants.pop(key,None)!=g:raise ValueError('invalid login link')
            session=self.factory(self.sites[origin]);keep=False
            try:
                form=await session.begin();access=secrets.token_urlsafe(32)
                self.logins[State.digest(access)]=Login(subject,origin,session,form,time.monotonic()+LOGIN_SESSION_SECONDS,key);keep=True
                return access
            finally:
                if not keep:await session.close()

    async def resume_grant(self,grant,access):
        """A consumed grant may resume only with its original live session cookie."""
        await self.reap()
        h=self.logins.get(State.digest(access))
        if h is None or not self.subject_allowed(h.subject) or h.expires<=time.monotonic() or not secrets.compare_digest(h.grant_digest,State.digest(grant)):
            return False
        return True

    @staticmethod
    def view(h):
        # Never return hidden values, cookie state, raw upstream HTML or password values.
        return {'status':'in_progress','website':h.site,'fields':list(h.form[2].values())}

    async def human_action(self,access,action,**args):
        await self.reap();key=State.digest(access);h=self.logins.get(key)
        if not h:raise ValueError('invalid or expired login')
        async with self.operation(h.subject,h.site):
            if self.logins.get(key) is not h:raise ValueError('login no longer active')
            if action=='view':return self.view(h)
            if action=='cancel':
                self.logins.pop(key);await h.session.close();return {'status':'cancelled'}
            if action!='submit':raise ValueError('unsupported action')
            try:
                next_form=await h.session.submit(h.form,args.get('values',{}))
                if next_form is not None:
                    h.form=next_form;return self.view(h)
                self.state.save(h.subject,h.site,h.session.storage())
                self.logins.pop(key);await h.session.close();return {'status':'authenticated'}
            except BaseException:
                # Never retry a password/OTP submission automatically or keep a stale CSRF form.
                self.logins.pop(key,None);await h.session.close();raise

    async def query(self,subject,origin,mode,url=None,query=None,offset=0,revision=None):
        self.site(origin)
        async with self.operation(subject,origin):
            storage=self.state.load(subject,origin)
            if not storage:return {'status':'login_required'}
            if storage.get('kind')!='http-v1':return {'status':'login_required'}
            session=self.factory(self.sites[origin],storage)
            try:
                if mode=='status':result={'status':'authenticated' if await session.probe() else 'login_required','engine':'http'}
                elif mode=='fetch':result=await session.fetch(url,offset=offset,revision=revision)
                else:
                    async with asyncio.timeout(30):result=await session.search(query)
                if result['status']=='login_required':self.state.delete(subject,origin)
                else:self.state.save(subject,origin,session.storage())
                return result
            finally:await session.close()

    async def logout(self,subject,origin):
        self.site(origin)
        async with self.operation(subject,origin):
            self.grants={k:v for k,v in self.grants.items() if v[:2]!=(subject,origin)}
            for k,h in list(self.logins.items()):
                if (h.subject,h.site)==(subject,origin):self.logins.pop(k);await h.session.close()
            self.state.delete(subject,origin);return {'status':'logged_out'}

    async def close(self):
        if self.reaper:
            self.reaper.cancel();await asyncio.gather(self.reaper,return_exceptions=True)
        for h in self.logins.values():await h.session.close()
        self.logins.clear();self.state.close()
