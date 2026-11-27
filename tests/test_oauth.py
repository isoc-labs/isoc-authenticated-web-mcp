import asyncio
import time
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from isoc_web.oauth import OAuthVerifier


def test_oauth_access_token_verification_and_stable_subject():
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    resource='http://127.0.0.1:12345/mcp';issuer='https://issuer.example.com';verifier=OAuthVerifier(issuer,resource,private.public_key(),'test-key')
    now=int(time.time());claims={'iss':issuer,'aud':resource,'sub':'user-one','client_id':'client-a','scope':'web:read','iat':now,'exp':now+60}
    def issue(changes=None,headers=None,key=None):return jwt.encode({**claims,**(changes or {})},key or private,algorithm='RS256',headers=headers or {'kid':'test-key','typ':'at+jwt'})
    async def run():
        first=await verifier.verify_token(issue());second=await verifier.verify_token(issue({'client_id':'client-b'}));other=await verifier.verify_token(issue({'sub':'user-two'}))
        assert first and second and other and first.subject==second.subject and first.subject!=other.subject
        for change in [{'aud':'https://wrong.example.com/mcp'},{'iss':'https://wrong.example.com'},{'exp':now-1},{'scope':'other'},{'sub':''},{'aud':[resource,'other']}]:assert await verifier.verify_token(issue(change)) is None
        assert await verifier.verify_token(issue(headers={'kid':'wrong','typ':'at+jwt'})) is None
        assert await verifier.verify_token(issue(headers={'kid':'test-key','typ':'JWT'})) is None
        assert await verifier.verify_token(issue(key=rsa.generate_private_key(public_exponent=65537,key_size=2048))) is None
    asyncio.run(run())
