"""Read the site's published MadCap index as data, never execute its scripts."""
import asyncio
import json
import re
from bisect import bisect_right
from urllib.parse import urljoin,urlsplit
from .https_transport import NetworkPolicyError

MAX_ASSET=256*1024
MAX_STEM_CHUNKS=96
MAX_TOPIC_CHUNKS=32
MAX_INDEX_BYTES=4*1024*1024
TOKEN=re.compile(r"""\s*(?:(?P<string>"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')|(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)|(?P<punct>[{}\[\]:,]))""")


def string_value(raw):
    out=[];i=1
    escapes={'"':'"',"'":"'",'\\':'\\','/':'/','b':'\b','f':'\f','n':'\n','r':'\r','t':'\t','v':'\v'}
    while i<len(raw)-1:
        c=raw[i];i+=1
        if c!='\\':out.append(c);continue
        c=raw[i];i+=1
        if c in escapes:out.append(escapes[c]);continue
        if c in ('u','x'):
            n=4 if c=='u' else 2
            value=raw[i:i+n]
            if len(value)!=n or not re.fullmatch('[0-9a-fA-F]+',value):raise ValueError('invalid index escape')
            out.append(chr(int(value,16)));i+=n;continue
        raise ValueError('unsupported index escape')
    return ''.join(out)


def parse_amd(text):
    """Strict data-only AMD wrapper with JS literals and trailing commas."""
    m=re.fullmatch(r'\s*define\s*\((.*)\)\s*;?\s*',text,re.S)
    if not m:raise ValueError('unsupported index wrapper')
    body=m.group(1).strip();pos=0;tokens=[]
    while pos<len(body):
        t=TOKEN.match(body,pos)
        if not t:raise ValueError('non-data token in index')
        tokens.append((t.lastgroup,t.group(t.lastgroup)));pos=t.end()
        if len(tokens)>100000:raise ValueError('index token budget exceeded')
    i=0
    def pop():
        nonlocal i
        if i>=len(tokens):raise ValueError('unexpected end of index')
        t=tokens[i];i+=1;return t
    def peek(value):return i<len(tokens) and tokens[i]==('punct',value)
    def take(value):
        if pop()!=('punct',value):raise ValueError('invalid index punctuation')
    def value(depth=0):
        if depth>24:raise ValueError('index nesting exceeded')
        k,v=pop()
        if k=='string':return string_value(v)
        if k=='number':return json.loads(v)
        if k=='name' and v in ('true','false','null'):return {'true':True,'false':False,'null':None}[v]
        if k=='punct' and v in ('{','['):
            obj=v=='{';end='}' if obj else ']';out={} if obj else []
            while not peek(end):
                if obj:
                    keytype,key=pop()
                    if keytype=='string':key=string_value(key)
                    elif keytype!='name':raise ValueError('invalid index key')
                    if key in out:raise ValueError('duplicate index key')
                    take(':');out[key]=value(depth+1)
                else:out.append(value(depth+1))
                if peek(end):break
                take(',')
            take(end);return out
        raise ValueError('non-literal index expression')
    result=value()
    if i!=len(tokens) or not isinstance(result,dict):raise ValueError('invalid index object')
    return result


class IndexLoginRequired(Exception):pass


async def search_index(session,query):
    words=set(re.findall(r'\w+',query.casefold(),flags=re.UNICODE))
    if not words or len(words)>12:return {'status':'unsupported_search','message':'Use up to 12 document search words.'}
    root=session.site.document_prefix+'Data/'
    budget=0
    async def asset(name):
        nonlocal budget
        if not re.fullmatch(r'Search(?:Stem_Chunk[0-9]+|Topic_Chunk[0-9]+)?\.js',name):
            raise NetworkPolicyError('unrecognized search asset')
        url=session.site.url(root+name)
        async with session.client.stream('GET',url) as r:
            if r.status_code in (301,302,303,307,308,401,403):
                if r.status_code in (401,403):raise IndexLoginRequired()
                loc=r.headers.get('location','')
                if loc and session.site.is_auth(urljoin(url,loc)):raise IndexLoginRequired()
                raise NetworkPolicyError('index redirect rejected')
            if r.status_code!=200 or 'javascript' not in r.headers.get('content-type','').lower():raise ValueError('index asset unavailable')
            body=bytearray()
            async for chunk in r.aiter_bytes():
                body.extend(chunk);budget+=len(chunk)
                if len(body)>MAX_ASSET or budget>MAX_INDEX_BYTES:raise ValueError('index size budget exceeded')
        return parse_amd(body.decode('utf-8-sig'))
    async def load_batch(names):
        # Wait for every task to settle before the session can be closed.
        values=await asyncio.gather(*(asset(name) for name in names),return_exceptions=True)
        for value in values:
            if isinstance(value,BaseException):raise value
        return values
    try:
        meta=await asset('Search.js')
        stems=meta.get('s');topics=meta.get('t')
        if not isinstance(stems,list) or not 1<=len(stems)<=MAX_STEM_CHUNKS or not all(isinstance(x,str) for x in stems):raise ValueError('unsupported stem index')
        if not isinstance(topics,list) or not 1<=len(topics)<=MAX_TOPIC_CHUNKS or not all(type(x)==int and x>=0 for x in topics) or topics[0]!=0 or topics!=sorted(set(topics)):raise ValueError('invalid topic boundaries')
        matches={word:set() for word in words}
        # Exact-word semantics: inspect published lexical entries, not a guessed
        # stemmer. Bounded batches; discard unrelated postings immediately.
        for start in range(0,len(stems),4):
            batch=await load_batch([f'SearchStem_Chunk{i}.js' for i in range(start,min(start+4,len(stems)))])
            for chunk in batch:
                for variants in chunk.values():
                    if not isinstance(variants,dict):raise ValueError('invalid stem data')
                    for word,ids in variants.items():
                        key=word.casefold()
                        if key not in matches:continue
                        if not isinstance(ids,list) or not all(type(x)==int and 0<=x<=100000 for x in ids):raise ValueError('invalid posting')
                        matches[key].update(ids)
        ids=set.intersection(*matches.values())
        by_chunk={}
        for i in ids:by_chunk.setdefault(bisect_right(topics,i)-1,[]).append(i)
        results=[]
        for start in range(0,len(by_chunk),4):
            keys=sorted(by_chunk)[start:start+4]
            batch=await load_batch([f'SearchTopic_Chunk{i}.js' for i in keys])
            for n,chunk in zip(keys,batch):
                for i in by_chunk[n]:
                    row=chunk.get(str(i))
                    if not isinstance(row,dict) or not isinstance(row.get('u'),str) or not isinstance(row.get('t'),str):raise ValueError('missing topic record')
                    target=urljoin(session.site.url(root+f'SearchTopic_Chunk{n}.js'),row['u']).split('#',1)[0]
                    try:
                        if not session.site.is_doc(target) or urlsplit(target).query or not urlsplit(target).path.lower().endswith(('.htm','.html')):continue
                    except ValueError:continue
                    title=row['t']
                    score=sum(word in title.casefold() for word in words)
                    results.append((score,i,{'url':target,'title':title[:300]}))
        results.sort(key=lambda x:(-x[0],x[1]))
        out=[];seen=set()
        for _,_,r in results:
            if r['url'] in seen:continue
            seen.add(r['url']);out.append(r)
            if len(out)>=20:break
        return {'status':'ok','engine':'http','search_mode':'madcap_exact_word_and','results':out,'matched_topic_count':len(ids),'untrusted_content':True}
    except IndexLoginRequired:return {'status':'login_required'}
