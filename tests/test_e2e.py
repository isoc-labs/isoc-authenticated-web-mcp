import asyncio
import json
import os
import secrets
import socket
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from playwright.async_api import async_playwright
from isoc_web.app import create_app
from isoc_web.state import State

CHROME=os.environ.get('ISOC_TEST_CHROMIUM')
# Mock-site browser tests may run without the Chromium sandbox only in the isolated, one-shot
# GitHub Actions environment (scripts/test.sh sets the opt-out there). Never honoured elsewhere.
SANDBOX = not (os.environ.get('ISOC_TEST_NO_SANDBOX') == '1' and os.environ.get('GITHUB_ACTIONS') == 'true')

class Fixture(BaseHTTPRequestHandler):
    tokens={secrets.token_hex(16):'alice',secrets.token_hex(16):'bob'}
    def log_message(self,*args):pass
    def html(self,text,status=200,headers=()):
        self.send_response(status)
        self.send_header('Content-Type','text/html; charset=utf-8')
        for k,v in headers:self.send_header(k,v)
        self.end_headers();self.wfile.write(text.encode())
    def do_POST(self):
        data=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        u=data.get('u',[''])[0];p=data.get('p',[''])[0]
        if self.path!='/login' or p!='fixture-'+u or u not in self.tokens.values():
            self.html('invalid login',403);return
        t=next(k for k,v in self.tokens.items() if v==u)
        self.html('',303,[('Set-Cookie',f'session={t}; Path=/; HttpOnly; Max-Age=3600; SameSite=Strict'),('Location','/private')])
    def do_GET(self):
        path=urlsplit(self.path).path
        token=next((x.strip()[8:] for x in self.headers.get('Cookie','').split(';') if x.strip().startswith('session=')),None)
        user=self.tokens.get(token)
        if not user or path=='/login':
            self.html('''<title>Fixture login</title><form method="post" action="/login"><label for="u">User</label><input style="position:absolute;left:60px;top:40px;width:250px;height:35px" name="u" id="u"><label for="p">Password</label><input style="position:absolute;left:60px;top:100px;width:250px;height:35px" type="password" name="p" id="p"><button style="position:absolute;left:60px;top:160px;width:130px;height:35px">Sign in</button></form>''');return
        if path=='/dynamic':
            self.html(f'<title>Dynamic docs</title><script>document.addEventListener("DOMContentLoaded",()=>{{let main=document.createElement("main");main.dataset.authenticated="";main.textContent="dynamic content for {user}";document.body.append(main)}})</script><body></body>');return
        if path=='/dynamic-rotate':
            present='fresh=from-http' in self.headers.get('Cookie','')
            value='rotation preserved' if present else 'missing rotation'
            self.html(f'<title>Dynamic rotation</title><script>document.addEventListener("DOMContentLoaded",()=>{{let main=document.createElement("main");main.dataset.authenticated="";main.textContent="{value}";document.body.append(main)}})</script><body></body>',headers=[('Set-Cookie','fresh=from-http; Path=/; HttpOnly; Max-Age=3600; SameSite=Strict')]);return
        if path=='/redirect-out':
            self.html('',302,[('Location','http://127.0.0.1:1/')]);return
        if path=='/expired':
            self.html('expired',401);return
        if path=='/redirect-doc':
            self.html('',302,[('Location','/document')]);return
        if path=='/rotate':
            self.html(f'<main data-authenticated>rotated {user}</main>',headers=[('Set-Cookie','aux=updated; Path=/; HttpOnly; Max-Age=3600; SameSite=Strict')]);return
        if path=='/check-rotation':
            self.html(f'<main data-authenticated>rotation={"aux=updated" in self.headers.get("Cookie","")}</main>');return
        if path=='/search':
            q=parse_qs(urlsplit(self.path).query).get('q',[''])[0]
            result=f'<a href="/document">{user} network document</a>' if q=='network' else ''
            self.html(f'<main data-authenticated>{result}</main>');return
        self.html(f'<title>Private documentation</title><main data-authenticated>private network content for {user}</main>')

@asynccontextmanager
async def server(root, origin):
    sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(128)
    base=f'http://127.0.0.1:{sock.getsockname()[1]}'
    app=create_app(root,origin,CHROME,base)
    srv=uvicorn.Server(uvicorn.Config(app,log_level='error',access_log=False,lifespan='on'))
    task=asyncio.create_task(srv.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if srv.started:break
            if task.done():await task
            await asyncio.sleep(.03)
        assert srv.started
        yield base
    finally:
        srv.should_exit=True;await asyncio.wait_for(task,10);sock.close()

@asynccontextmanager
async def client(base,token):
    async with httpx.AsyncClient(headers={'Authorization':'Bearer '+token},timeout=25) as http:
        async with streamable_http_client(base+'/mcp',http_client=http) as (r,w,_):
            async with ClientSession(r,w) as session:
                await session.initialize();yield session

async def call(c,name,**args):
    result=await c.call_tool(name,args)
    assert not result.isError, result.content
    return result.structuredContent or json.loads(result.content[0].text)

async def login(page,link,user):
    await page.goto(link)
    await page.locator('#screen[src^="data:image/png;base64,"]').wait_for(timeout=10000)
    async def click(x,y):
        image=page.locator('#screen');box=await image.bounding_box()
        async with page.expect_response(lambda r:r.url.endswith('/handoff/action')) as response:
            await image.click(position={'x':x*box['width']/1000,'y':y*box['height']/700})
        assert (await response.value).ok;await page.wait_for_timeout(100)
    async def type_value(value):
        await page.locator('#input').fill(value)
        async with page.expect_response(lambda r:r.url.endswith('/handoff/action')) as response:
            await page.locator('#typing button').click()
        assert (await response.value).ok;await page.wait_for_timeout(100)
    await click(120,58);await type_value(user)
    await click(120,118);await type_value('fixture-'+user)
    await click(120,178)
    await page.locator('#finish').click()
    await page.get_by_text('Login completed. Return to your AI chat.').wait_for(timeout=10000)


def test_real_remote_mcp_login_search_restart_and_isolation(tmp_path):
    assert CHROME and os.path.isfile(CHROME), 'set ISOC_TEST_CHROMIUM to a real Chromium executable'
    fixture=ThreadingHTTPServer(('127.0.0.1',0),Fixture)
    thread=threading.Thread(target=fixture.serve_forever,daemon=True);thread.start()
    origin=f'http://127.0.0.1:{fixture.server_port}';root=tmp_path/'state'
    s=State(root);ta,tb=s.provision(),s.provision();s.close()
    async def scenario():
        async with server(root,origin) as base:
            async with httpx.AsyncClient() as h:
                assert (await h.post(base+'/mcp',json={})).status_code==401
            async with client(base,ta) as a,client(base,tb) as b:
                assert {t.name for t in (await a.list_tools()).tools}=={'authenticate','auth_status','search','fetch','logout'}
                assert (await call(a,'search',website=origin,query='network'))['status']=='login_required'
                link=(await call(a,'authenticate',website=origin))['login_url']
                linkb=(await call(b,'authenticate',website=origin))['login_url']
                async with async_playwright() as pw:
                    browser=await pw.chromium.launch(executable_path=CHROME,headless=True,chromium_sandbox=SANDBOX)
                    try:
                        page=await browser.new_page(viewport={'width':1280,'height':1100})
                        await login(page,link,'alice')
                        async with httpx.AsyncClient() as h:
                            reused=await h.post(base+'/handoff/redeem',headers={'Origin':base,'Authorization':'Bearer '+link.split('#')[1]},json={})
                            assert reused.status_code==403
                        assert (await call(b,'auth_status',website=origin))['status']=='login_required'
                        await login(page,linkb,'bob')
                    finally:await browser.close()
                for c,u in [(a,'alice'),(b,'bob')]:
                    assert (await call(c,'auth_status',website=origin))['status']=='authenticated'
                    sr=await call(c,'search',website=origin,query='network')
                    assert sr['engine']=='http'
                    assert sr['results']==[{'url':origin+'/document','title':u+' network document'}]
                    doc=await call(c,'fetch',url=origin+'/document')
                    assert doc['engine']=='http' and doc['text']=='private network content for '+u
                assert (await a.call_tool('fetch',{'url':'http://127.0.0.1:1/'})).isError
                assert (await a.call_tool('fetch',{'url':origin+'/redirect-out'})).isError
                redirected=await call(a,'fetch',url=origin+'/redirect-doc')
                assert redirected['engine']=='http' and redirected['url']==origin+'/document'
                assert (await call(a,'fetch',url=origin+'/expired'))['status']=='login_required'
                assert (await call(a,'fetch',url=origin+'/rotate'))['engine']=='http'
                assert (await call(a,'fetch',url=origin+'/check-rotation'))['text']=='rotation=True'
                assert (await call(b,'fetch',url=origin+'/check-rotation'))['text']=='rotation=False'
                dynamic=await call(a,'fetch',url=origin+'/dynamic')
                assert dynamic['engine']=='browser' and dynamic['text']=='dynamic content for alice'
                dynamic_rotation=await call(a,'fetch',url=origin+'/dynamic-rotate')
                assert dynamic_rotation['engine']=='browser' and dynamic_rotation['text']=='rotation preserved'

        async with server(root,origin) as base:
            async with client(base,ta) as a,client(base,tb) as b:
                assert (await call(a,'fetch',url=origin+'/document'))['text'].endswith('alice')
                assert (await call(b,'fetch',url=origin+'/document'))['text'].endswith('bob')
                assert (await call(a,'logout',website=origin))['status']=='logged_out'
                assert (await call(a,'auth_status',website=origin))['status']=='login_required'
                assert (await call(b,'auth_status',website=origin))['status']=='authenticated'
    try:asyncio.run(scenario())
    finally:fixture.shutdown();fixture.server_close();thread.join()
