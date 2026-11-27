"""Human login handoff; short-lived server state, HttpOnly resume cookie."""
import json
from urllib.parse import urlsplit
from starlette.responses import JSONResponse
from .app import HEADERS
from .http_service import LOGIN_SESSION_SECONDS


class HandoffHTTP:
    def __init__(self,svc,base):
        self.svc=svc
        self.base=base
        self.secure=urlsplit(base).scheme=='https'
        self.cookie='__Host-isoc-login' if self.secure else 'isoc-login-dev'

    def check(self,r):
        if r.headers.get('origin')!=self.base or r.headers.get('content-type','').split(';')[0]!='application/json':
            raise ValueError('invalid origin')

    async def redeem(self,r):
        try:
            self.check(r)
            h=r.headers.get('authorization','')
            if not h.startswith('Bearer ') or not 10<len(h)<256:raise ValueError('invalid grant')
            access=await self.svc.redeem(h[7:])
            response=JSONResponse({'status':'in_progress'},headers=HEADERS)
            response.set_cookie(self.cookie,access,max_age=LOGIN_SESSION_SECONDS,path='/',secure=self.secure,httponly=True,samesite='strict')
            return response
        except Exception:
            return JSONResponse({'error':'login link invalid or unavailable'},status_code=403,headers=HEADERS)

    async def action(self,r):
        try:
            self.check(r)
            token=r.cookies.get(self.cookie,'')
            if not 10<len(token)<256:raise ValueError('invalid resume cookie')
            body=bytearray()
            async for chunk in r.stream():
                body.extend(chunk)
                if len(body)>8192:raise ValueError('request too large')
            v=json.loads(body)
            a=v.pop('action')
            result=await self.svc.human_action(token,a,**v)
            response=JSONResponse(result,headers=HEADERS)
            if result['status'] in ('authenticated','cancelled'):
                response.delete_cookie(self.cookie,path='/',secure=self.secure,httponly=True,samesite='strict')
            return response
        except Exception:
            return JSONResponse({'error':'login action unavailable'},status_code=403,headers=HEADERS)
