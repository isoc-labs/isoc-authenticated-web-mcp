import asyncio
import base64
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urljoin, urlencode
from playwright.async_api import async_playwright
from .state import State
from .http_engine import HttpEngine, NeedsBrowser


class LocalFixturePolicy:
    """Deliberately not an Internet egress policy. Only a local synthetic fixture."""
    def __init__(self, origin: str):
        u = urlsplit(origin)
        if u.scheme != "http" or u.hostname != "127.0.0.1" or not u.port or u.path or u.query or u.fragment or u.username or u.password:
            raise ValueError("development requires explicit http://127.0.0.1:PORT origin")
        self.origin = origin

    def check(self, url: str) -> str:
        u = urlsplit(url)
        if u.username or u.password or f"{u.scheme}://{u.netloc}" != self.origin or not u.path.startswith("/"):
            raise ValueError("URL outside approved fixture origin")
        return url


class WorkerContext:
    def __init__(self, owner, browser, context):
        self.owner=owner
        self.browser=browser
        self.context=context

    def __getattr__(self, name):
        return getattr(self.context,name)

    async def close(self):
        try:
            await self.browser.close()
        finally:
            self.owner.workers.discard(self.browser)


@dataclass
class Handoff:
    subject: str
    context: object
    page: object
    expiry: float


class BrowserService:
    def __init__(self, state: State, origin: str, chromium: str, base: str):
        self.state = state
        self.policy = LocalFixturePolicy(origin)
        self.origin = origin
        self.http = HttpEngine(self.policy)
        self.chromium = chromium
        self.base = base
        self.pw = None
        self.workers = set()
        self.lock = asyncio.Lock()
        self.grants: dict[str, tuple[str, float]] = {}
        self.handoffs: dict[str, Handoff] = {}

    async def context(self, storage=None, human=False):
        if self.pw is None:
            self.pw = await async_playwright().start()
        # Each operation and human handoff receives a new sandboxed Chromium process.
        # This is not a complete host/network tenant isolation boundary.
        browser = await self.pw.chromium.launch(executable_path=self.chromium, headless=True, chromium_sandbox=True, args=["--disable-background-networking", "--disable-component-update", "--disable-sync"])
        self.workers.add(browser)
        try:
            ctx = await browser.new_context(storage_state=storage, accept_downloads=False, service_workers="block", viewport={"width": 1000, "height": 700})
        except Exception:
            await browser.close()
            self.workers.discard(browser)
            raise
        async def gate(route):
            try:
                self.policy.check(route.request.url)
                if route.request.method != "GET" and not (human and route.request.method == "POST" and urlsplit(route.request.url).path == "/login"):
                    raise ValueError("method not permitted")
            except ValueError:
                await route.abort()
                return
            await route.continue_()
        await ctx.route("**/*", gate)
        await ctx.route_web_socket("**/*", lambda ws: ws.close())
        ctx.set_default_timeout(8000)
        ctx.set_default_navigation_timeout(12000)
        return WorkerContext(self,browser,ctx)

    async def reap(self):
        now = time.monotonic()
        self.grants = {k:v for k,v in self.grants.items() if v[1] > now}
        for k, h in list(self.handoffs.items()):
            if h.expiry <= now:
                self.handoffs.pop(k)
                await h.context.close()

    async def grant(self, subject):
        async with self.lock:
            await self.reap()
            if len(self.grants) >= 32:
                raise ValueError("too many pending logins")
            self.grants = {k:v for k,v in self.grants.items() if v[0] != subject}
            token = secrets.token_urlsafe(32)
            self.grants[State.digest(token)] = (subject, time.monotonic()+300)
            return {"status":"login_required", "login_url":f"{self.base}/login#{token}", "expires_in_seconds":300}

    async def redeem(self, token):
        async with self.lock:
            await self.reap()
            grant = self.grants.pop(State.digest(token), None)
            if not grant:
                raise ValueError("invalid or expired login link")
            if len(self.handoffs) >= 4 or any(h.subject == grant[0] for h in self.handoffs.values()):
                raise ValueError("login already active or capacity reached")
            ctx = await self.context(human=True)
            try:
                page = await ctx.new_page()
                await page.goto(self.origin+"/login", wait_until="domcontentloaded")
            except Exception:
                await ctx.close()
                raise
            access = secrets.token_urlsafe(32)
            self.handoffs[State.digest(access)] = Handoff(grant[0],ctx,page,time.monotonic()+300)
            return access

    async def human_action(self, access, action, **args):
        async with self.lock:
            await self.reap()
            key = State.digest(access)
            h = self.handoffs.get(key)
            if not h:
                raise ValueError("invalid or expired handoff")
            if action == "click":
                x,y = int(args["x"]),int(args["y"])
                if not (0 <= x < 1000 and 0 <= y < 700):
                    raise ValueError("outside viewport")
                await h.page.mouse.click(x,y)
            elif action == "text":
                text = args["text"]
                if not isinstance(text,str) or len(text)>1024:
                    raise ValueError("invalid input")
                await h.page.keyboard.insert_text(text)
            elif action == "key":
                if args.get("key") not in ("Tab","Enter","Backspace","Escape"):
                    raise ValueError("unsupported key")
                await h.page.keyboard.press(args["key"])
            elif action == "finish":
                await h.page.goto(self.origin+"/private",wait_until="domcontentloaded")
                if not await h.page.locator("[data-authenticated]").count():
                    return {"status":"login_required"}
                self.state.save(h.subject,self.origin,await h.context.storage_state(indexed_db=True))
                self.handoffs.pop(key)
                await h.context.close()
                return {"status":"authenticated"}
            elif action == "cancel":
                self.handoffs.pop(key)
                await h.context.close()
                return {"status":"cancelled"}
            elif action != "view":
                raise ValueError("unsupported action")
            return {"status":"in_progress", "image":base64.b64encode(await h.page.screenshot(type="png")).decode()}

    async def query(self,subject,mode,url=None,query=None):
        async with self.lock:
            await self.reap()
            if mode=="fetch":
                self.policy.check(url)
            storage=self.state.load(subject,self.origin)
            if storage is None:
                return {"status":"login_required"}
            try:
                result,updated=await self.http.query(storage,mode,url,query)
            except NeedsBrowser as exc:
                if exc.storage is not None:
                    storage=exc.storage
            else:
                self.state.save(subject,self.origin,updated)
                return result
            ctx=await self.context(storage)
            try:
                page=await ctx.new_page()
                await page.goto(self.origin+"/private",wait_until="domcontentloaded")
                if not await page.locator("[data-authenticated]").count():
                    return {"status":"login_required"}
                if mode=="status":
                    self.state.save(subject,self.origin,await ctx.storage_state(indexed_db=True))
                    return {"status":"authenticated","engine":"browser"}
                target=url if mode=="fetch" else self.origin+"/search?"+urlencode({"q":query})
                await page.goto(self.policy.check(target),wait_until="domcontentloaded")
                self.policy.check(page.url)
                if not await page.locator("[data-authenticated]").count():
                    return {"status":"login_required"}
                self.state.save(subject,self.origin,await ctx.storage_state(indexed_db=True))
                if mode=="fetch":
                    return {"status":"ok","engine":"browser","url":page.url,"title":await page.title(),"text":(await page.locator("main").inner_text())[:20000],"untrusted_content":True}
                links=[]
                for a in await page.locator("main a[href]").all():
                    try:
                        href=self.policy.check(urljoin(page.url,await a.get_attribute("href")))
                    except ValueError:
                        continue
                    links.append({"url":href,"title":(await a.inner_text())[:300]})
                    if len(links)>=20:
                        break
                return {"status":"ok","engine":"browser","results":links,"untrusted_content":True}
            finally:
                await ctx.close()

    async def logout(self,subject):
        async with self.lock:
            self.grants={k:v for k,v in self.grants.items() if v[0]!=subject}
            for k,h in list(self.handoffs.items()):
                if h.subject==subject:
                    self.handoffs.pop(k)
                    await h.context.close()
            self.state.delete(subject,self.origin)
            return {"status":"logged_out"}

    async def close(self):
        for worker in list(self.workers):
            await worker.close()
            self.workers.discard(worker)
        if self.pw:
            await self.pw.stop()
        self.state.close()
