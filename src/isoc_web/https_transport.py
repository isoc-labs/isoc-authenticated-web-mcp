"""Exact-origin, DNS-pinned HTTPS transport. No proxy or private-network access."""
import asyncio
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit,unquote
import certifi
import httpcore
import httpx
from httpcore._backends.auto import AutoBackend


class NetworkPolicyError(ValueError):
    pass


class PublicOrigin:
    def __init__(self, origin):
        u=urlsplit(origin)
        if (u.scheme!='https' or not u.hostname or u.netloc!=u.hostname or u.path or u.query or u.fragment
                or '.' not in u.hostname or not u.hostname.isascii() or u.hostname.endswith('.')):
            raise NetworkPolicyError('HTTPS DNS origin required')
        if len(u.hostname)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in u.hostname.split('.')):
            raise NetworkPolicyError('invalid DNS hostname')
        try:
            ipaddress.ip_address(u.hostname)
        except ValueError:
            pass
        else:
            raise NetworkPolicyError('IP literals not permitted')
        self.origin=origin
        self.host=u.hostname

    def check(self, url):
        if not isinstance(url,str) or any(ord(c)<32 or ord(c)==127 for c in url) or '\\' in url:
            raise NetworkPolicyError('invalid URL')
        u=urlsplit(url)
        if re.search(r'%(?:2f|5c|3f|23|25|00)',u.path,re.I):
            raise NetworkPolicyError('ambiguous encoded path')
        decoded=unquote(u.path)
        if ('%' in decoded or '\\' in decoded or any(ord(c)<32 or ord(c)==127 for c in decoded) or any(seg in ('.','..') for seg in decoded.split('/')) or decoded.startswith('//')):
            raise NetworkPolicyError('ambiguous URL path')
        if u.scheme!='https' or u.netloc!=self.host or not u.path.startswith('/') or u.fragment:
            raise NetworkPolicyError('URL outside configured HTTPS origin')
        return url


def public_ip(value):
    try:
        addr=ipaddress.ip_address(value)
    except ValueError:
        raise NetworkPolicyError('invalid DNS address') from None
    if (not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_loopback or addr.is_link_local
            or getattr(addr,'ipv4_mapped',None) is not None or getattr(addr,'sixtofour',None) is not None
            or getattr(addr,'teredo',None) is not None or (addr.version==6 and addr in ipaddress.ip_network('64:ff9b::/96'))):
        raise NetworkPolicyError('non-public DNS destination rejected')
    return str(addr)


class PinnedBackend(AutoBackend):
    def __init__(self,policy):
        self.policy=policy

    async def connect_tcp(self,host,port,timeout=None,local_address=None,socket_options=None):
        if host!=self.policy.host or port!=443 or local_address is not None:
            raise NetworkPolicyError('connection outside configured origin')
        async with asyncio.timeout(timeout or 8):
            addresses=await asyncio.get_running_loop().getaddrinfo(host,port,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
            # Reject mixed public/private answers; connect only to a validated numeric IP.
            ips=list(dict.fromkeys(public_ip(row[4][0]) for row in addresses))
            if not ips:
                raise NetworkPolicyError('no public address')
            last=None
            for ip in ips:
                try:
                    return await super().connect_tcp(ip,port,timeout=timeout,socket_options=socket_options)
                except httpcore.ConnectError as exc:
                    last=exc
            raise httpcore.ConnectError('public connection unavailable') from last

    async def connect_unix_socket(self,*args,**kwargs):
        raise NetworkPolicyError('Unix socket not permitted')


class ResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream):
        self.stream=stream
    async def __aiter__(self):
        async for chunk in self.stream:
            yield chunk
    async def aclose(self):
        await self.stream.aclose()


class PinnedTransport(httpx.AsyncBaseTransport):
    def __init__(self, policy):
        self.policy=policy
        self.pool=httpcore.AsyncConnectionPool(ssl_context=ssl.create_default_context(cafile=certifi.where()),network_backend=PinnedBackend(policy),max_connections=4,max_keepalive_connections=2,retries=0)
    async def handle_async_request(self,request):
        self.policy.check(str(request.url))
        if request.headers.get('host')!=self.policy.host:
            raise NetworkPolicyError('Host override rejected')
        # Do not accept caller-supplied SNI or extension overrides.
        req=httpcore.Request(method=request.method,url=httpcore.URL(scheme=request.url.raw_scheme,host=request.url.raw_host,port=request.url.port,target=request.url.raw_path),headers=request.headers.raw,content=request.stream,extensions={'timeout':request.extensions.get('timeout',{})})
        response=await self.pool.handle_async_request(req)
        return httpx.Response(response.status,headers=response.headers,stream=ResponseStream(response.stream),extensions=response.extensions)
    async def aclose(self):
        await self.pool.aclose()
