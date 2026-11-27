import asyncio
import socket
import pytest
import httpx
from isoc_web.https_transport import PublicOrigin,public_ip,PinnedBackend,NetworkPolicyError
from isoc_web.site_http import Site,SiteSession
from isoc_web.http_service import HttpService,Busy
from isoc_web.state import State

@pytest.mark.parametrize('address',['127.0.0.1','10.0.0.1','169.254.169.254','100.64.0.1','224.0.0.1','::1','fc00::1','::ffff:127.0.0.1','64:ff9b::a00:1'])
def test_non_public_address_rejected(address):
    with pytest.raises(NetworkPolicyError):public_ip(address)

@pytest.mark.parametrize('url',['http://docs.example.com/a','https://evil.example.com/a','https://docs.example.com@evil.example.com/a','https://docs.example.com/a/../private','https://docs.example.com/a/%2e%2e/private','https://docs.example.com/a/%252e%252e/private','https://docs.example.com//x','https://docs.example.com/a\\b','https://docs.example.com:443/a'])
def test_exact_origin_and_path(url):
    with pytest.raises(NetworkPolicyError):PublicOrigin('https://docs.example.com').check(url)


def test_dns_mixed_private_addresses_rejected_before_connect(monkeypatch):
    async def run():
        async def addresses(*a,**k):return [(socket.AF_INET,socket.SOCK_STREAM,6,'',('93.184.216.34',443)),(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]
        monkeypatch.setattr(asyncio.get_running_loop(),'getaddrinfo',addresses)
        with pytest.raises(NetworkPolicyError):await PinnedBackend(PublicOrigin('https://docs.example.com')).connect_tcp('docs.example.com',443,timeout=1)
    asyncio.run(run())


def make_site(host,search=True):
    return Site('https://'+host,'/auth/login','/auth/','/docs/home.htm','/docs/','Private docs','/docs/search' if search else None,return_parameter='rd')


class Fixture:
    def __init__(self):self.calls=[];self.expired=set()
    def handler(self,r):
        from urllib.parse import parse_qs
        host=r.url.host;path=r.url.path;cookies=r.headers.get('cookie','');form=parse_qs(r.content.decode());self.calls.append((host,path,r.method))
        def html(s,headers=None):return httpx.Response(200,headers={'Content-Type':'text/html',**(headers or {})},text=s)
        def redirect(path,headers=None):return httpx.Response(303,headers={'Location':path,**(headers or {})})
        if path=='/auth/login':return html('<form method="post" action="/auth/start"><input type="hidden" name="csrf" value="private-hidden"><input name="email" type="email"></form>')
        if path=='/auth/start' and r.method=='POST':
            assert form['csrf']==['private-hidden'] and form['email'][0] in ('alice@example.com','bob@example.com')
            return html('<form method="post" action="/auth/verify"><input type="hidden" name="csrf" value="otp-hidden"><input name="code" type="text"></form>',{'Set-Cookie':'pending='+form['email'][0].split('@')[0]+'; Path=/; Secure; HttpOnly'})
        if path=='/auth/verify' and r.method=='POST':
            assert form['csrf']==['otp-hidden'] and form['code']==['123456']
            user='alice' if 'pending=alice' in cookies else 'bob'
            return redirect('/docs/home.htm',{'Set-Cookie':'session='+user+'; Path=/; Secure; HttpOnly'})
        user='alice' if 'session=alice' in cookies else 'bob' if 'session=bob' in cookies else None
        if not user or (host,user) in self.expired:return redirect('/auth/login')
        if path=='/docs/redirect':return redirect('https://evil.example.com/private')
        if path=='/docs/logout-redirect':return redirect('/auth/logout')
        if path=='/docs/home.htm':return html('<title>Private docs</title><main>Private docs for '+user+'<a href="/docs/network.htm">Network</a></main>')
        if path=='/docs/search':return html('<title>Search</title><a href="/docs/network.htm">Network '+user+'</a><a href="https://evil.example.com/x">External</a>')
        if path=='/docs/network.htm':return html('<title>Network</title><main>Private network content for '+user+' at '+host+'</main>')
        return httpx.Response(404)
    def session(self,site,storage=None):return SiteSession(site,storage,httpx.MockTransport(self.handler))


def test_two_site_two_stage_login_and_session_isolation(tmp_path):
    async def run():
        f=Fixture();a=make_site('docs.example.com');b=make_site('other.example.com',False);state=State(tmp_path/'state');u=state.subject(state.provision());v=state.subject(state.provision());svc=HttpService(state,[a,b],'http://127.0.0.1:12345',f.session)
        async def login(subject,site,user):
            g=(await svc.grant(subject,site.origin))['login_url'].split('#')[1]
            t=await svc.redeem(g)
            with pytest.raises(ValueError):await svc.redeem(g)
            fields=await svc.human_action(t,'view');assert [x['name'] for x in fields['fields']]==['email'];assert 'private-hidden' not in str(fields)
            fields=await svc.human_action(t,'submit',values={'email':user+'@example.com'});assert [x['name'] for x in fields['fields']]==['code'];assert 'otp-hidden' not in str(fields)
            assert (await svc.human_action(t,'submit',values={'code':'123456'}))['status']=='authenticated'
            with pytest.raises(ValueError):await svc.human_action(t,'view')
        try:
            await login(u,a,'alice');assert (await svc.query(v,a.origin,'status'))['status']=='login_required';assert (await svc.query(u,b.origin,'status'))['status']=='login_required'
            await login(v,a,'bob');await login(u,b,'alice')
            assert (await svc.query(u,a.origin,'search',query='network'))['results'][0]['title']=='Network alice'
            assert (await svc.query(v,a.origin,'fetch',url=a.origin+'/docs/network.htm'))['text']=='Network Private network content for bob at docs.example.com'
            partial=await svc.query(u,b.origin,'search',query='network');assert partial['status']=='partial_search' and partial['results']
            with pytest.raises(NetworkPolicyError):await svc.query(u,a.origin,'fetch',url=a.origin+'/docs/redirect')
            with pytest.raises(NetworkPolicyError):await svc.query(u,a.origin,'fetch',url=a.origin+'/docs/logout-redirect')
            assert not any(host=='evil.example.com' or path=='/auth/logout' for host,path,method in f.calls)
            f.expired.add(('docs.example.com','alice'));assert (await svc.query(u,a.origin,'status'))['status']=='login_required'
            assert (await svc.query(v,a.origin,'status'))['status']=='authenticated'
            await svc.logout(u,b.origin);assert (await svc.query(u,b.origin,'status'))['status']=='login_required'
        finally:await svc.close()
    asyncio.run(run())


def test_basic_active_limit_and_cleanup(tmp_path):
    async def run():
        s=State(tmp_path/'state');site=make_site('docs.example.com');svc=HttpService(s,[site],'http://127.0.0.1:12345');ready=asyncio.Event();release=asyncio.Event()
        async def hold(i):
            async with svc.operation(str(i),site.origin):
                if len(svc.active)==20:ready.set()
                await release.wait()
        tasks=[asyncio.create_task(hold(i)) for i in range(20)]
        try:
            await asyncio.wait_for(ready.wait(),2)
            with pytest.raises(Busy):
                async with svc.operation('21',site.origin):pass
            with pytest.raises(Busy):
                async with svc.operation('0',site.origin):pass
            release.set();await asyncio.gather(*tasks);assert not svc.active and not svc.pending
        finally:release.set();await asyncio.gather(*tasks,return_exceptions=True);await svc.close()
    asyncio.run(run())


def test_long_document_pagination_and_revision():
    async def run():
        site=make_site('docs.example.com')
        body='A'*19999+'한'+'B'*20000+'끝'
        changed=False
        def handler(r):
            text='Private docs' if r.url.path=='/docs/home.htm' else body+('updated' if changed else '')
            return httpx.Response(200,headers={'content-type':'text/html'},text=text)
        s=SiteSession(site,transport=httpx.MockTransport(handler))
        try:
            url=site.origin+'/docs/long.htm'
            a=await s.fetch(url)
            assert a['next_offset']==20000 and a['text'].endswith('한')
            b=await s.fetch(url,a['next_offset'],a['revision'])
            c=await s.fetch(url,b['next_offset'],b['revision'])
            assert a['text']+b['text']+c['text']==body
            assert c['next_offset'] is None and not c['truncated']
            assert c['total_characters']==len(body)
            with pytest.raises(ValueError):await s.fetch(url,20000)
            with pytest.raises(ValueError):await s.fetch(url,-1)
            with pytest.raises(ValueError):await s.fetch(url,len(body)+1,a['revision'])
            changed=True
            assert (await s.fetch(url,a['next_offset'],a['revision']))['status']=='document_changed'
            assert (await s.fetch(url))['revision']!=a['revision']
        finally:await s.close()
    asyncio.run(run())
