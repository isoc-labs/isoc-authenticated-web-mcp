"""External OAuth resource-server verification; never issues identity tokens."""
import hashlib
from urllib.parse import urlsplit
import jwt
from mcp.server.auth.provider import AccessToken


class OAuthVerifier:
    def __init__(self,issuer,resource,public_key,key_id,scope='web:read'):
        u=urlsplit(issuer)
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise ValueError('trusted HTTPS OAuth issuer required')
        if not key_id or not public_key:raise ValueError('trusted signing key and key ID required')
        self.issuer=issuer;self.resource=resource;self.public_key=public_key;self.key_id=key_id;self.scope=scope

    async def verify_token(self,token):
        if not isinstance(token,str) or len(token)>8192:return None
        try:
            header=jwt.get_unverified_header(token)
            if header.get('typ','').lower()!='at+jwt' or header.get('kid')!=self.key_id or header.get('alg')!='RS256':return None
            claims=jwt.decode(token,self.public_key,algorithms=['RS256'],issuer=self.issuer,audience=self.resource,options={'require':['iss','sub','aud','exp','iat','client_id','scope'],'strict_aud':True})
            sub=claims['sub'];client=claims['client_id'];scope=claims['scope']
            if not isinstance(sub,str) or not 0<len(sub)<=512 or not isinstance(client,str) or not client or not isinstance(scope,str) or self.scope not in scope.split():return None
            subject=hashlib.sha256((self.issuer+'\0'+sub).encode()).hexdigest()[:32]
            return AccessToken(token=token,client_id=client,subject=subject,scopes=scope.split(),expires_at=int(claims['exp']),resource=self.resource)
        except (jwt.PyJWTError,ValueError,TypeError,KeyError):return None
