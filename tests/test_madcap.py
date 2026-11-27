import asyncio
import httpx
import pytest
from isoc_web.madcap import parse_amd
from isoc_web.site_http import Site,SiteSession
from isoc_web.https_transport import NetworkPolicyError


def test_data_only_literal_parser():
    assert parse_amd(r"""define({r:0.5,s:['Azure','x\u0020y'],p:{"vtap":[1,2,],},u:[true,null]});""")=={'r':0.5,'s':['Azure','x y'],'p':{'vtap':[1,2]},'u':[True,None]}


@pytest.mark.parametrize('value',["define(function(){return {}});","define({a:alert(1)});","define({a:1,a:2});","define({a:1});window.x=1","define({a:undefined});"])
def test_reject_non_data(value):
    with pytest.raises(ValueError):parse_amd(value)


def make_site():
    return Site('https://docs.example.com','/auth/login','/auth/','/docs/home.htm','/docs/','Private docs',search_index='madcap')


def test_index_exact_word_and_scope():
    seen=[]
    assets={
        'Search.js':"define({s:['a','v'],t:[0,2]});",
        'SearchStem_Chunk0.js':'define({"azur":{"azure":[0,1,2,3],},"other":{"other":[2],},});',
        'SearchStem_Chunk1.js':'define({"vtap":{"vtap":[0,2,3],},"vtaps":{"vtaps":[1],},});',
        'SearchTopic_Chunk0.js':'define({"0":{u:"../Azure.htm",t:"Azure vTAP"}, "1":{u:"../Other.htm",t:"Other"}});',
        'SearchTopic_Chunk1.js':'define({"2":{u:"../Network.htm",t:"Network"}, "3":{u:"https://evil.example.com/a.htm",t:"External"}});',
    }
    def handler(r):
        seen.append(str(r.url))
        if r.url.path=='/docs/home.htm':return httpx.Response(200,headers={'content-type':'text/html'},text='Private docs')
        return httpx.Response(200,headers={'content-type':'application/javascript'},text=assets[r.url.path.rsplit('/',1)[1]])
    async def run():
        s=SiteSession(make_site(),transport=httpx.MockTransport(handler))
        try:
            r=await s.search('Azure vTAP')
            assert r['status']=='ok' and r['search_mode']=='madcap_exact_word_and'
            assert [x['url'] for x in r['results']]==['https://docs.example.com/docs/Azure.htm','https://docs.example.com/docs/Network.htm']
            assert r['matched_topic_count']==3
            assert all('evil.example.com' not in u for u in seen)
        finally:await s.close()
    asyncio.run(run())


@pytest.mark.parametrize('location,expected',[('/auth/login','login_required'),('https://evil.example.com/','reject')])
def test_index_redirect_not_followed(location,expected):
    seen=[]
    def handler(r):
        seen.append(str(r.url))
        if r.url.path=='/docs/home.htm':return httpx.Response(200,headers={'content-type':'text/html'},text='Private docs')
        return httpx.Response(302,headers={'location':location})
    async def run():
        s=SiteSession(make_site(),transport=httpx.MockTransport(handler))
        try:
            if expected=='reject':
                with pytest.raises(NetworkPolicyError):await s.search('azure')
            else:assert (await s.search('azure'))['status']==expected
            assert len(seen)==2
        finally:await s.close()
    asyncio.run(run())
