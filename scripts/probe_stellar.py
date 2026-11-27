"""Opt-in live pre-auth check; never submits email, password or OTP."""
import asyncio
import json
from pathlib import Path
from isoc_web.site_http import Site, SiteSession

async def main():
    path=Path(__file__).resolve().parents[1]/'config'/'sites.example.json'
    site=Site(**json.loads(path.read_text())[0]);session=SiteSession(site)
    try:
        target,hidden,visible=await session.begin()
        assert target==site.origin+'/auth/start'
        assert set(visible)=={'email'}
        assert 'csrf' in hidden and 'rd' in hidden
        assert hidden['rd']==site.probe_path
        assert not await session.probe()
        print('LIVE_STELLAR_PREAUTH=PASS; email not submitted; protected probe unauthenticated')
    finally:await session.close()

if __name__=='__main__':asyncio.run(main())
