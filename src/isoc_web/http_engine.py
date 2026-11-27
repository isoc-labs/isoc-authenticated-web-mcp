"""Read-only HTTP fast path for the approved local fixture; no public egress."""
from copy import deepcopy
from html.parser import HTMLParser
from http.cookiejar import Cookie
import time
from urllib.parse import urlencode, urljoin, urlsplit
import httpx

MAX_BODY = 2 * 1024 * 1024
MAX_REDIRECTS = 5


class NeedsBrowser(Exception):
    """Content or storage requires rendering, not a network-policy failure."""
    def __init__(self, storage=None):
        super().__init__("browser rendering required")
        self.storage = storage


class Document(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.authenticated = False
        self.login = False
        self.main = False
        self.title_active = False
        self.hidden = []
        self.title = []
        self.text = []
        self.links = []
        self.anchor = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'main' and 'data-authenticated' in a:
            self.main = self.authenticated = True
        if tag == 'form' and a.get('action') == '/login':
            self.login = True
        if tag == 'title':
            self.title_active = True
        if tag in ('script','style','template','noscript'):
            self.hidden.append(tag)
        if self.main and not self.hidden and tag == 'a' and a.get('href'):
            self.anchor = (a['href'], [])

    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()
        if tag == 'title':
            self.title_active = False
        if tag == 'a' and self.anchor:
            self.links.append((self.anchor[0], ' '.join(' '.join(self.anchor[1]).split())))
            self.anchor = None
        if tag == 'main':
            self.main = False

    def handle_data(self, data):
        if self.hidden:
            return
        if self.title_active:
            self.title.append(data)
        if self.main:
            self.text.append(data)
            if self.anchor:
                self.anchor[1].append(data)


class HttpEngine:
    def __init__(self, policy):
        self.policy = policy
        self.origin = policy.origin
        self.host = urlsplit(self.origin).hostname

    def _cookie_jar(self, storage):
        jar = httpx.Cookies()
        if not isinstance(storage.get('cookies'), list):
            raise NeedsBrowser()
        for item in storage['cookies']:
            # Deliberately conservative: the current fixture has only host cookies.
            # Real sites with cross-origin/partitioned credentials must use an
            # explicitly qualified adapter, not a flattened cookie mapping.
            if item.get('domain') != self.host or item.get('partitionKey') or item.get('secure'):
                raise NeedsBrowser()
            if not isinstance(item.get('path'), str) or not item['path'].startswith('/'):
                raise NeedsBrowser()
            expires = item.get('expires', -1)
            if expires != -1 and expires <= time.time():
                continue
            rest = {'SameSite': item.get('sameSite','Lax')}
            if item.get('httpOnly'):
                rest['HttpOnly'] = None
            jar.jar.set_cookie(Cookie(0,item['name'],item['value'],None,False,self.host,False,False,item['path'],True,False,None if expires==-1 else int(expires),expires==-1,None,None,rest,False))
        return jar

    def _storage(self, old, jar):
        new = deepcopy(old)
        jar.clear_expired_cookies()
        result=[]
        for c in jar:
            if c.domain != self.host or c.secure:
                raise NeedsBrowser()
            rest={k.lower():v for k,v in c._rest.items()}
            same=str(rest.get('samesite','Lax')).capitalize()
            if same not in ('Strict','Lax','None'):
                raise NeedsBrowser()
            result.append({'name':c.name,'value':c.value,'domain':c.domain,'path':c.path,'expires':c.expires if c.expires is not None else -1,'httpOnly':'httponly' in rest,'secure':c.secure,'sameSite':same})
        new['cookies']=result
        return new

    async def _document(self, client, target):
        for _ in range(MAX_REDIRECTS+1):
            self.policy.check(target)
            async with client.stream('GET',target) as response:
                if response.status_code in (301,302,303,307,308):
                    location=response.headers.get('location')
                    if not location:
                        raise ValueError('invalid redirect')
                    target=self.policy.check(urljoin(target,location))
                    continue
                if response.status_code in (401,403):
                    return None,target
                if response.status_code!=200:
                    raise ValueError('document request failed')
                if 'text/html' not in response.headers.get('content-type','').lower():
                    raise ValueError('unsupported document content type')
                body=bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body)>MAX_BODY:
                        raise ValueError('document exceeds size limit')
                doc=Document()
                doc.feed(body.decode(response.encoding or 'utf-8',errors='replace'))
                doc.close()
                if doc.login and not doc.authenticated:
                    return None,target
                return doc,target
        raise ValueError('redirect limit exceeded')

    async def query(self, storage, mode, url=None, query=None):
        target=self.origin+'/private' if mode=='status' else url if mode=='fetch' else self.origin+'/search?'+urlencode({'q':query})
        self.policy.check(target)
        jar=self._cookie_jar(storage)
        async with httpx.AsyncClient(cookies=jar,follow_redirects=False,trust_env=False,timeout=8,headers={'Accept':'text/html'}) as client:
            doc,actual=await self._document(client,target)
            updated=self._storage(storage,client.cookies.jar)
            if doc is None:
                # JS-managed credentials may make the HTTP login page ambiguous.
                if any(o.get('localStorage') or o.get('indexedDB') for o in storage.get('origins',[])):
                    raise NeedsBrowser(updated)
                return {'status':'login_required','engine':'http'},updated
            if not doc.authenticated:
                raise NeedsBrowser(updated)
            if mode=='status':
                return {'status':'authenticated','engine':'http'},updated
            if mode=='fetch':
                return {'status':'ok','engine':'http','url':actual,'title':' '.join(' '.join(doc.title).split()),'text':' '.join(' '.join(doc.text).split())[:20000],'untrusted_content':True},updated
            links=[]
            for href,title in doc.links:
                try:
                    checked=self.policy.check(urljoin(actual,href))
                except ValueError:
                    continue
                links.append({'url':checked,'title':title[:300]})
                if len(links)>=20:
                    break
            return {'status':'ok','engine':'http','results':links,'untrusted_content':True},updated
