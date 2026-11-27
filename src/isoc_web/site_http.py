"""Configured same-origin HTML form authentication and document reads."""
import asyncio
import hashlib
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin,urlsplit,urlencode
from http.cookiejar import Cookie
import httpx
from .https_transport import PublicOrigin,PinnedTransport,NetworkPolicyError
from .http_engine import MAX_BODY,MAX_REDIRECTS


@dataclass(frozen=True)
class Site:
    origin:str
    login_path:str
    auth_prefix:str
    probe_path:str
    document_prefix:str
    content_marker:str
    search_path:str|None=None
    search_parameter:str='q'
    return_parameter:str|None=None
    search_index:str|None=None

    def __post_init__(self):
        policy=PublicOrigin(self.origin)
        for p in (self.login_path,self.auth_prefix,self.probe_path,self.document_prefix,self.search_path):
            if p is not None:
                if not p.startswith('/') or p.startswith('//') or '?' in p or '#' in p:
                    raise ValueError('site paths must be absolute paths only')
                policy.check(self.origin+p)
        if not self.auth_prefix.endswith('/') or not self.document_prefix.endswith('/') or not self.login_path.startswith(self.auth_prefix) or not self.probe_path.startswith(self.document_prefix) or not self.content_marker:
            raise ValueError('explicit authentication and document paths required')
        if self.search_path and not self.search_path.startswith(self.document_prefix):
            raise ValueError('search must be in document scope')
        if self.search_index not in (None,'madcap') or (self.search_index and self.search_path):raise ValueError('invalid search adapter')
        if not self.search_parameter.isidentifier() or (self.return_parameter and not self.return_parameter.isidentifier()):raise ValueError('invalid site parameter')

    @property
    def policy(self):return PublicOrigin(self.origin)

    def url(self,path):return self.policy.check(self.origin+path)
    def is_auth(self,url):return urlsplit(self.policy.check(url)).path.startswith(self.auth_prefix)
    def is_doc(self,url):return urlsplit(self.policy.check(url)).path.startswith(self.document_prefix)


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.forms=[];self.form=None;self.links=[];self.anchor=None;self.title=[];self.text=[];self.title_on=False;self.hidden=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag in ('script','style','template','noscript'):self.hidden.append(tag)
        if self.hidden:return
        if tag=='title':self.title_on=True
        if tag=='form':
            self.form={'action':a.get('action',''),'method':a.get('method','get').lower(),'inputs':[]}
        if tag=='input' and self.form is not None and a.get('name') and 'disabled' not in a:
            self.form['inputs'].append({'name':a['name'],'type':a.get('type','text').lower(),'value':a.get('value',''),'label':a.get('placeholder') or a.get('aria-label') or a['name']})
        if tag=='a' and a.get('href'):self.anchor=(a['href'],[])
    def handle_endtag(self,tag):
        if self.hidden:
            if self.hidden[-1]==tag:self.hidden.pop()
            return
        if tag=='title':self.title_on=False
        if tag=='form' and self.form is not None:self.forms.append(self.form);self.form=None
        if tag=='a' and self.anchor:self.links.append((self.anchor[0],' '.join(' '.join(self.anchor[1]).split())));self.anchor=None
    def handle_data(self,data):
        if not self.hidden:
            self.text.append(data)
            if self.title_on:self.title.append(data)
            if self.anchor:self.anchor[1].append(data)
    @property
    def content(self):return ' '.join(' '.join(self.text).split())
    @property
    def heading(self):return ' '.join(' '.join(self.title).split())


class SiteSession:
    def __init__(self,site,storage=None,transport=None):
        self.site=site;self.policy=site.policy
        cookies=httpx.Cookies()
        for c in (storage or {}).get('cookies',[]):
            if not self.cookie_allowed(c['domain']):raise NetworkPolicyError('cookie domain outside site')
            cookies.jar.set_cookie(Cookie(0,c['name'],c['value'],None,False,c['domain'],c['domain_specified'],c['domain'].startswith('.'),c['path'],True,c['secure'],c['expires'],c['expires'] is None,None,None,c.get('rest',{}),False))
        self.client=httpx.AsyncClient(transport=transport or PinnedTransport(self.policy),cookies=cookies,follow_redirects=False,trust_env=False,timeout=8,headers={'Accept':'text/html','User-Agent':'ISOC-Authorized-Web/0.1'})

    def cookie_allowed(self,domain):
        # Parent-domain cookies may only be sent to this exact configured origin.
        h=self.policy.host;d=domain.lstrip('.')
        return d==h or (domain.startswith('.') and '.' in d and h.endswith('.'+d))

    def storage(self):
        self.client.cookies.jar.clear_expired_cookies()
        return {'kind':'http-v1','cookies':[{'name':c.name,'value':c.value,'domain':c.domain,'domain_specified':c.domain_specified,'path':c.path,'secure':c.secure,'expires':c.expires,'rest':dict(c._rest)} for c in self.client.cookies.jar if self.cookie_allowed(c.domain)]}

    async def close(self):await self.client.aclose()

    async def request(self,url,*,login=False,fields=None):
        async with asyncio.timeout(20):
            return await self._request(url,login=login,fields=fields)

    async def _request(self,url,*,login=False,fields=None):
        method='POST' if fields is not None else 'GET'
        for _ in range(MAX_REDIRECTS+1):
            self.policy.check(url)
            auth_allowed=self.site.is_auth(url) and (login or urlsplit(url).path==self.site.login_path)
            if not (self.site.is_doc(url) or auth_allowed) or (method=='POST' and (not login or not self.site.is_auth(url))):
                raise NetworkPolicyError('URL outside site operation scope')
            async with self.client.stream(method,url,data=fields if method=='POST' else None) as r:
                if r.status_code in (301,302,303,307,308):
                    if method=='POST' and r.status_code in (307,308):raise NetworkPolicyError('credential replay redirect rejected')
                    if not r.headers.get('location'):raise ValueError('redirect missing destination')
                    url=self.policy.check(urljoin(url,r.headers['location']));method='GET';fields=None;continue
                if r.status_code in (401,403):return None,url
                if r.status_code!=200:raise ValueError('site request failed')
                if 'text/html' not in r.headers.get('content-type','').lower():raise ValueError('unsupported site content')
                body=bytearray()
                async for chunk in r.aiter_bytes():
                    body.extend(chunk)
                    if len(body)>MAX_BODY:raise ValueError('site response too large')
                page=Page();page.feed(body.decode(r.encoding or 'utf-8',errors='replace'));page.close();return page,url
        raise ValueError('redirect limit exceeded')

    def login_detected(self,page,url):
        if page is None:return False
        for f in page.forms:
            if f['method']!='post':continue
            if any(i['type'] in ('password','email') or i['name'].casefold() in ('otp','code','passcode','password') for i in f['inputs']):return True
            try:
                if self.site.is_auth(urljoin(url,f['action'] or url)):return True
            except ValueError:
                continue
        return False

    def is_authenticated(self,page,url):
        return page is not None and self.site.is_doc(url) and self.site.content_marker.casefold() in page.content.casefold() and not self.login_detected(page,url)

    async def probe(self):
        page,url=await self.request(self.site.url(self.site.probe_path))
        return self.is_authenticated(page,url)

    async def begin(self):
        url=self.site.url(self.site.login_path)
        if self.site.return_parameter:url+='?'+urlencode({self.site.return_parameter:self.site.probe_path})
        page,url=await self.request(url,login=True)
        return self.login_form(page,url)

    def login_form(self,page,url):
        if page is None or not self.site.is_auth(url):raise ValueError('login form unavailable')
        forms=[]
        for f in page.forms:
            if f['method']!='post':continue
            target=self.policy.check(urljoin(url,f['action'] or url))
            if not self.site.is_auth(target):continue
            hidden={};visible={}
            for i in f['inputs']:
                name=i['name'];kind=i['type']
                if name in hidden or name in visible:raise ValueError('ambiguous login form')
                if kind=='hidden':hidden[name]=i['value']
                elif kind in ('text','email','password','number','tel'):visible[name]={'name':name,'type':kind,'label':i['label'][:100]}
                elif kind not in ('submit','button','reset'):raise ValueError('login form requires unsupported interaction')
            if visible and len(visible)<=8 and len(hidden)<=32:forms.append((target,hidden,visible))
        if len(forms)!=1:raise ValueError('login form not uniquely supported')
        return forms[0]

    async def submit(self,form,values):
        target,hidden,visible=form
        if set(values)!=set(visible) or any(not isinstance(v,str) or not v or len(v)>1024 for v in values.values()):raise ValueError('invalid login fields')
        page,url=await self.request(target,login=True,fields={**hidden,**values})
        if self.is_authenticated(page,url) and await self.probe():return None
        if page is None:raise ValueError('site denied login')
        return self.login_form(page,url)

    async def fetch(self,url,offset=0,revision=None):
        if type(offset)!=int or not 0<=offset<=MAX_BODY:raise ValueError("invalid document offset")
        if offset and (not isinstance(revision,str) or len(revision)!=64):raise ValueError("continuation requires document revision")
        if not self.site.is_doc(url):raise NetworkPolicyError('document path required')
        if not await self.probe():return {'status':'login_required'}
        page,actual=await self.request(url)
        if page is None or self.site.is_auth(actual) or self.login_detected(page,actual):return {'status':'login_required'}
        if not self.site.is_doc(actual):raise NetworkPolicyError('document path required')
        content=page.content
        if not content.strip():return {'status':'unsupported_rendering','message':'This document requires rendering; external browser fallback is not enabled.'}
        current=hashlib.sha256(content.encode('utf-8')).hexdigest()
        if revision is not None and revision!=current:
            return {'status':'document_changed','message':'Document changed; restart at offset zero without a revision.'}
        if offset>len(content):raise ValueError('document offset beyond end')
        end=min(offset+20000,len(content))
        return {'status':'ok','engine':'http','url':actual,'title':page.heading,'text':content[offset:end],
                'offset':offset,'next_offset':end if end<len(content) else None,
                'total_characters':len(content),'revision':current,'truncated':end<len(content),'untrusted_content':True}

    async def search(self,query):
        if not await self.probe():return {'status':'login_required'}
        if self.site.search_index=='madcap':
            from .madcap import search_index
            return await search_index(self,query)
        if not self.site.search_path:return await self.link_search(query)
        page,url=await self.request(self.site.url(self.site.search_path)+'?'+urlencode({self.site.search_parameter:query}))
        if page is None or self.site.is_auth(url) or self.login_detected(page,url):return {'status':'login_required'}
        results=[];seen=set()
        for href,title in page.links:
            try:
                target=self.policy.check(urljoin(url,href))
                if not self.site.is_doc(target):continue
            except ValueError:continue
            if target not in seen and title:
                seen.add(target);results.append({'url':target,'title':title[:300]})
            if len(results)>=20:break
        return {'status':'ok','engine':'http','results':results,'untrusted_content':True}

    async def link_search(self,query):
        # Bounded, explicitly partial search for linked static documentation.
        # It is not a replacement for an actual site-wide search index.
        queue=[self.site.url(self.site.probe_path)];seen=set();results=[]
        terms=query.casefold().split()
        while queue and len(seen)<12:
            target=queue.pop(0)
            if target in seen:continue
            seen.add(target)
            page,actual=await self.request(target)
            if page is None or self.site.is_auth(actual) or self.login_detected(page,actual):return {'status':'login_required'}
            if all(t in page.content.casefold() for t in terms):
                results.append({'url':actual,'title':page.heading[:300] or actual})
            for href,title in page.links:
                try:
                    link=self.policy.check(urljoin(actual,href).split('#',1)[0]);parts=urlsplit(link)
                    if not self.site.is_doc(link) or parts.query or not parts.path.lower().endswith(('.htm','.html')):continue
                except ValueError:continue
                if link not in seen and link not in queue and len(queue)<24:queue.append(link)
        return {'status':'partial_search','engine':'http','results':results,'pages_examined':len(seen),'message':'Bounded linked-document search only; site-wide search index is not verified.','untrusted_content':True}
