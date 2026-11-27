import asyncio
from pathlib import Path
import pytest
from isoc_web.browser import BrowserService
from isoc_web.state import State


def test_pending_grant_replacement_expiry_and_logout(tmp_path):
    async def run():
        s=State(tmp_path/'state'); a=s.subject(s.provision());b=s.subject(s.provision())
        svc=BrowserService(s,'http://127.0.0.1:12345','unused','http://127.0.0.1:12346')
        try:
            first=(await svc.grant(a))['login_url'].split('#')[1]
            second=(await svc.grant(a))['login_url'].split('#')[1]
            other=(await svc.grant(b))['login_url'].split('#')[1]
            assert first!=second
            with pytest.raises(ValueError):await svc.redeem(first)
            k=State.digest(second);svc.grants[k]=(a,0)
            with pytest.raises(ValueError):await svc.redeem(second)
            await svc.logout(b)
            with pytest.raises(ValueError):await svc.redeem(other)
        finally:await svc.close()
    asyncio.run(run())
