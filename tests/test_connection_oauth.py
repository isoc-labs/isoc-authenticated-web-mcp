"""Accountless connection OAuth qualification.

Real MCP SDK client and real OAuth/MCP endpoints run in-process under the exact
public Host/TLS-scheme policy of the staging app, with a real Chromium run for
the consent screen. Websites, credentials and OTPs are synthetic only.
"""
import asyncio
import base64
import datetime
import hashlib
import logging
import os
import re
import secrets
import socket
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientMetadata
from playwright.async_api import async_playwright

from isoc_web import connection_oauth
from isoc_web.http_app import create_http_app
from test_e2e import call
from test_public_http import Fixture, make_site

CHROME = os.environ.get('ISOC_TEST_CHROMIUM')
# Mock-site browser tests may run without the Chromium sandbox only in the isolated, one-shot
# GitHub Actions environment (scripts/test.sh sets the opt-out there). Never honoured elsewhere.
SANDBOX = not (os.environ.get('ISOC_TEST_NO_SANDBOX') == '1' and os.environ.get('GITHUB_ACTIONS') == 'true')
BASE = 'https://browser.example.com'
RESOURCE = BASE + '/mcp'
SITE_HOST = 'docs.example.com'
CALLBACK = 'https://chatgpt.com/connector/oauth/' + 'A' * 30
OTHER_CALLBACK = 'https://chatgpt.com/connector/oauth/' + 'B' * 30
LOGIN_COOKIE = '__Host-isoc-login'
FORM = {'Content-Type': 'application/x-www-form-urlencoded'}
REGISTRATION = {'token_endpoint_auth_method': 'none', 'grant_types': ['authorization_code', 'refresh_token'],
                'response_types': ['code'], 'scope': 'web:read', 'client_name': 'Test AI client'}


@pytest.fixture
def clock(monkeypatch):
    """Move time.time() forward without sleeping (token, code and connection lifetimes)."""
    real = time.time
    offset = [0.0]
    monkeypatch.setattr(time, 'time', lambda: real() + offset[0])

    class Clock:
        def advance(self, seconds):
            offset[0] += seconds
    return Clock()


class Env:
    def __init__(self, tmp_path, extra_callbacks=()):
        self.root = tmp_path / 'state'
        self.site = make_site(SITE_HOST)
        self.fixture = Fixture()
        self.extra_callbacks = list(extra_callbacks)

    def app(self):
        return create_http_app(self.root, [self.site], BASE, self.fixture.session, staging=True,
                               accountless=True, extra_callbacks=self.extra_callbacks)

    @asynccontextmanager
    async def running(self):
        app = self.app()
        async with app.router.lifespan_context(app):
            yield app

    def rows(self, sql, *args):
        con = sqlite3.connect(self.root / 'identities.sqlite')
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()


def web(app, **kw):
    """One person's browser or HTTP client: its own cookie jar, exact public origin."""
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 1234)),
                             base_url=BASE, timeout=20, **kw)


def pkce():
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')


async def new_client(app, redirect=CALLBACK, **override):
    async with web(app) as h:
        r = await h.post('/register', json={**REGISTRATION, 'redirect_uris': [redirect], **override})
        assert r.status_code == 201, r.text
        return r.json()


def authorize_params(client_id, challenge, redirect=CALLBACK, state='state-1', **override):
    p = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': redirect, 'code_challenge': challenge,
         'code_challenge_method': 'S256', 'state': state, 'scope': 'web:read', 'resource': RESOURCE, **override}
    return {k: v for k, v in p.items() if v is not None}


def request_id(location):
    return parse_qs(urlsplit(location).query)['request'][0]


async def consent(browser, location, decision='approve'):
    page = await browser.get(location)
    assert page.status_code == 200, page.text
    return await browser.post('/connect', data={'request': request_id(location), 'decision': decision}, headers={'Origin': BASE})


async def authorize_code(app, client_id, challenge, redirect=CALLBACK, state='state-1'):
    async with web(app) as browser:
        r = await browser.get('/authorize', params=authorize_params(client_id, challenge, redirect, state))
        assert r.status_code == 302 and '/connect?request=' in r.headers['location'], (r.status_code, r.text, dict(r.headers))
        done = await consent(browser, r.headers['location'])
        assert done.status_code == 303, done.text
        q = parse_qs(urlsplit(done.headers['location']).query)
        assert q['state'] == [state] and q['iss'] and 'code' in q, done.headers['location']
        return q['code'][0]


async def token_request(app, **data):
    async with web(app) as h:
        return await h.post('/token', data=data)


async def connect(app, client=None, redirect=CALLBACK, state='state-1'):
    """One complete new connection: DCR (unless given), consent screen and PKCE token exchange."""
    client = client or await new_client(app, redirect)
    verifier, challenge = pkce()
    code = await authorize_code(app, client['client_id'], challenge, redirect, state)
    r = await token_request(app, grant_type='authorization_code', client_id=client['client_id'], code=code,
                            code_verifier=verifier, redirect_uri=redirect, resource=RESOURCE)
    assert r.status_code == 200, r.text
    return client, r.json()


async def refresh(app, client, refresh_token, **over):
    return await token_request(app, grant_type='refresh_token', client_id=client['client_id'],
                               refresh_token=refresh_token, resource=RESOURCE, **over)


@asynccontextmanager
async def mcp(app, access_token):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 1234)),
                                 headers={'Authorization': 'Bearer ' + access_token}, timeout=20) as http:
        async with streamable_http_client(RESOURCE, http_client=http) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session


async def accepted(app, token):
    """True when the MCP endpoint accepts this bearer token (anything but 401)."""
    async with web(app) as h:
        r = await h.post('/mcp', headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json, text/event-stream'},
                         json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
    return r.status_code != 401


async def website_login(app, access_token, email, otp='123456', site=None):
    """The user's own two-step website login through the credential-free handoff UI."""
    site = site or 'https://' + SITE_HOST
    async with mcp(app, access_token) as c:
        link = (await call(c, 'authenticate', website=site))['login_url']
    grant = link.split('#', 1)[1]
    async with web(app) as human:
        r = await human.post('/handoff/redeem', json={}, headers={'Origin': BASE, 'Authorization': 'Bearer ' + grant})
        assert r.status_code == 200, r.text
        cookie = human.cookies.get(LOGIN_COOKIE)

        async def act(body):
            return await human.post('/handoff/action', json=body, headers={'Origin': BASE})
        assert [f['name'] for f in (await act({'action': 'view'})).json()['fields']] == ['email']
        assert [f['name'] for f in (await act({'action': 'submit', 'values': {'email': email}})).json()['fields']] == ['code']
        done = await act({'action': 'submit', 'values': {'code': otp}})
        assert done.json()['status'] == 'authenticated', done.text
    return {'grant': grant, 'login_cookie': cookie}


class MemoryStorage:
    def __init__(self):
        self.tokens = None
        self.client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


def test_real_sdk_client_completes_discovery_dcr_consent_pkce_and_calls_tools(tmp_path):
    env = Env(tmp_path)
    seen = {}

    async def run():
        async with env.running() as app:
            async with web(app) as h:
                meta = (await h.get('/.well-known/oauth-authorization-server')).json()
                assert meta['code_challenge_methods_supported'] == ['S256']
                assert meta['authorization_response_iss_parameter_supported'] is True
                assert 'none' in meta['token_endpoint_auth_methods_supported']
                assert set(meta['grant_types_supported']) == {'authorization_code', 'refresh_token'}
                for key in ('authorization_endpoint', 'token_endpoint', 'registration_endpoint', 'revocation_endpoint'):
                    assert meta[key].startswith(BASE + '/'), key
                prm = (await h.get('/.well-known/oauth-protected-resource/mcp')).json()
                assert prm['resource'] == RESOURCE and prm['scopes_supported'] == ['web:read']
                assert (await h.post('/mcp', json={})).status_code == 401

            async def open_in_user_browser(url):
                async with web(app) as browser:
                    r = await browser.get(url)
                    assert r.status_code == 302, r.text
                    location = r.headers['location']
                    seen['page'] = (await browser.get(location)).text
                    done = await browser.post('/connect', data={'request': request_id(location), 'decision': 'approve'},
                                              headers={'Origin': BASE})
                    assert done.status_code == 303, done.text
                    seen['callback'] = done.headers['location']

            async def wait_for_callback():
                q = parse_qs(urlsplit(seen['callback']).query)
                return q['code'][0], q['state'][0]

            storage = MemoryStorage()
            provider = OAuthClientProvider(
                RESOURCE,
                OAuthClientMetadata(redirect_uris=[CALLBACK], token_endpoint_auth_method='none',
                                    grant_types=['authorization_code', 'refresh_token'], response_types=['code'],
                                    scope='web:read', client_name='SDK test client'),
                storage, open_in_user_browser, wait_for_callback)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 1234)),
                                         auth=provider, timeout=20) as http:
                async with streamable_http_client(RESOURCE, http_client=http) as (r, w, _):
                    async with ClientSession(r, w) as c:
                        await c.initialize()
                        assert {t.name for t in (await c.list_tools()).tools} == {'authenticate', 'auth_status', 'search', 'fetch', 'logout'}
                        assert (await call(c, 'auth_status', website=env.site.origin))['status'] == 'login_required'
            assert storage.client and storage.tokens.refresh_token and storage.tokens.expires_in == 900
    asyncio.run(run())
    # The consent screen asks for no personal information and states the relay/operator facts.
    page = seen['page']
    assert re.findall(r'<input[^>]*>', page) and all('type="hidden"' in i for i in re.findall(r'<input[^>]*>', page))
    assert 'password' not in page.lower().replace('no account, email, password', '') and 'server operator controls' in page
    assert urlsplit(seen['callback']).netloc == 'chatgpt.com' and 'iss=' in seen['callback']


def test_authorization_and_registration_reject_unsafe_requests(tmp_path):
    env = Env(tmp_path, extra_callbacks=['https://claude.example/api/mcp/auth_callback'])

    async def run():
        async with env.running() as app:
            client = await new_client(app)
            _, challenge = pkce()
            good = authorize_params(client['client_id'], challenge)
            async with web(app) as browser:
                ok = await browser.get('/authorize', params=good)
                assert ok.status_code == 302 and '/connect?request=' in ok.headers['location']
                cases = {
                    'foreign resource': {'resource': 'https://evil.example.com/mcp'},
                    'unregistered redirect': {'redirect_uri': OTHER_CALLBACK},
                    'extra scope': {'scope': 'web:read admin'},
                    'plain pkce': {'code_challenge_method': 'plain'},
                    'no pkce': {'code_challenge': None},
                    'malformed challenge': {'code_challenge': 'short'},
                    'implicit flow': {'response_type': 'token'},
                    'oversized state': {'state': 's' * 2000},
                    'unknown client': {'client_id': 'nope'},
                }
                for name, change in cases.items():
                    r = await browser.get('/authorize', params={k: v for k, v in {**good, **change}.items() if v is not None})
                    location = r.headers.get('location', '')
                    assert r.status_code in (302, 400) and '/connect?request=' not in location, (name, r.status_code, location, r.text[:200])
                    if r.status_code == 302:  # protocol errors only ever go to the registered callback
                        assert urlsplit(location).netloc == 'chatgpt.com' and 'error=' in location, (name, location)
                dup = await browser.get('/authorize?' + urlencode(good) + '&state=again')
                assert dup.status_code == 400
                assert (await browser.get('/authorize?' + urlencode(good) + '&x=' + 'a' * 9000)).status_code == 413

            async with web(app) as h:
                bad = [
                    {'redirect_uris': ['http://chatgpt.com/connector/oauth/abc']},
                    {'redirect_uris': ['https://chatgpt.com.evil.example/connector/oauth/abc']},
                    {'redirect_uris': ['https://chatgpt.com/connector/oauth/abc/extra']},
                    {'redirect_uris': ['https://chatgpt.com/connector/oauth/abc?next=https://evil.example']},
                    {'redirect_uris': ['https://chatgpt.com/connector/oauth/abc#fragment']},
                    {'redirect_uris': ['https://evil.example/callback']},
                    {'redirect_uris': ['http://127.0.0.1:9999/callback']},
                    {'redirect_uris': [CALLBACK + str(i) for i in range(5)]},
                    {'redirect_uris': [CALLBACK], 'scope': 'web:read admin'},
                    {'redirect_uris': [CALLBACK], 'grant_types': ['authorization_code']},
                    {'redirect_uris': ['https://claude.example/api/mcp/auth_callback/extra']},
                    {'redirect_uris': ['https://claude.example/api/mcp/auth_callback?x=1']},
                ]
                for body in bad:
                    r = await h.post('/register', json={**REGISTRATION, **body})
                    assert r.status_code == 400, (body, r.status_code, r.text)
                assert (await h.post('/register', content=b'{"x":"' + b'a' * 20000 + b'"}', headers={'Content-Type': 'application/json'})).status_code == 413
                for allowed in ('https://chatgpt.com/connector_platform_oauth_redirect', 'https://claude.example/api/mcp/auth_callback'):
                    r = await h.post('/register', json={**REGISTRATION, 'redirect_uris': [allowed]})
                    assert r.status_code == 201, (allowed, r.text)
                # public token/consent endpoints bound their bodies and content types
                assert (await h.post('/token', content=b'a=' + b'b' * 20000, headers=FORM)).status_code == 413
                assert (await h.post('/token', content=b'{}', headers={'Content-Type': 'application/json'})).status_code == 400
                assert (await h.post('/connect', content=b'a=' + b'b' * 20000, headers=FORM)).status_code == 413
    asyncio.run(run())


def test_extra_callback_allowlist_must_be_exact_https(tmp_path):
    for bad in ('http://claude.example/cb', 'https://*.example.com/cb', 'https://claude.example/cb?x=1', 'https://claude.example/cb#f'):
        with pytest.raises(ValueError, match='exact HTTPS'):
            Env(tmp_path / 'case', extra_callbacks=[bad]).app()


def test_authorization_code_is_single_use_bound_to_client_pkce_redirect_and_expiry(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            one = await new_client(app)
            two = await new_client(app, OTHER_CALLBACK)
            verifier, challenge = pkce()
            code = await authorize_code(app, one['client_id'], challenge)
            form = {'grant_type': 'authorization_code', 'client_id': one['client_id'], 'code': code,
                    'code_verifier': verifier, 'redirect_uri': CALLBACK, 'resource': RESOURCE}
            for name, change in {'wrong verifier': {'code_verifier': 'x' * 64}, 'short verifier': {'code_verifier': 'x' * 42},
                                 'other redirect': {'redirect_uri': OTHER_CALLBACK}, 'other client': {'client_id': two['client_id']},
                                 'foreign resource': {'resource': 'https://evil.example.com/mcp'}}.items():
                r = await token_request(app, **{**form, **change})
                assert r.status_code == 400, (name, r.status_code, r.text)
            ok = await token_request(app, **form)
            assert ok.status_code == 200 and ok.json()['access_token']
            replay = await token_request(app, **form)
            assert replay.status_code == 400 and replay.json()['error'] == 'invalid_grant'

            verifier, challenge = pkce()
            code = await authorize_code(app, one['client_id'], challenge)
            clock.advance(91)
            late = await token_request(app, **{**form, 'code': code, 'code_verifier': verifier})
            assert late.status_code == 400

            verifier, challenge = pkce()
            code = await authorize_code(app, one['client_id'], challenge)
            race = await asyncio.gather(*[token_request(app, **{**form, 'code': code, 'code_verifier': verifier}) for _ in range(4)])
            assert sorted(r.status_code for r in race) == [200, 400, 400, 400]
            assert len(env.rows('SELECT subject FROM oauth_connections')) == 2  # one per successful exchange only
    asyncio.run(run())


def test_consent_is_bound_to_one_browser_is_single_use_and_rejects_csrf(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client = await new_client(app)
            _, challenge = pkce()
            async with web(app) as victim, web(app) as attacker:
                r = await victim.get('/authorize', params=authorize_params(client['client_id'], challenge))
                location = r.headers['location']
                form = {'request': request_id(location), 'decision': 'approve'}
                origin = {'Origin': BASE}
                # no decision before the intended browser loaded the screen and holds its cookie
                assert (await victim.post('/connect', data=form, headers=origin)).status_code == 403
                assert (await victim.get(location)).status_code == 200
                assert (await victim.get(location)).status_code == 200  # reload in the same browser
                assert (await attacker.get(location)).status_code == 403  # no takeover from another browser
                assert (await attacker.post('/connect', data=form, headers=origin)).status_code == 403
                assert (await victim.post('/connect', data=form)).status_code == 403  # cross-site form: no Origin
                assert (await victim.post('/connect', data=form, headers={'Origin': 'https://evil.example.com'})).status_code == 403
                assert (await victim.post('/connect', content=b'{}', headers={**origin, 'Content-Type': 'application/json'})).status_code == 400
                dup = f"request={form['request']}&decision=approve&decision=deny".encode()
                assert (await victim.post('/connect', content=dup, headers={**origin, **FORM})).status_code == 400
                assert (await victim.post('/connect', data={'request': 'x' * 43, 'decision': 'approve'}, headers=origin)).status_code == 400
                assert (await victim.post('/connect', data={**form, 'decision': 'maybe'}, headers=origin)).status_code == 400
                # a request opened in another person's browser cannot be decided with this browser's cookie
                other = await attacker.get('/authorize', params=authorize_params(client['client_id'], challenge, state='other'))
                assert (await attacker.get(other.headers['location'])).status_code == 200
                assert (await victim.post('/connect', data={'request': request_id(other.headers['location']), 'decision': 'approve'}, headers=origin)).status_code == 403
                assert env.rows('SELECT count(*) FROM oauth_connections') == [(0,)] and env.rows('SELECT count(*) FROM oauth_codes') == [(0,)]
                done = await victim.post('/connect', data=form, headers=origin)
                assert done.status_code == 303 and 'code=' in done.headers['location']
                assert (await victim.post('/connect', data=form, headers=origin)).status_code == 400  # one use

                r = await victim.get('/authorize', params=authorize_params(client['client_id'], challenge, state='denied'))
                denied = await consent(victim, r.headers['location'], 'deny')
                q = parse_qs(urlsplit(denied.headers['location']).query)
                assert q['error'] == ['access_denied'] and q['state'] == ['denied'] and q['iss'] and 'code' not in q
                assert env.rows('SELECT count(*) FROM oauth_codes') == [(1,)]  # only the approved request issued a code

                r = await victim.get('/authorize', params=authorize_params(client['client_id'], challenge, state='late'))
                clock.advance(301)
                assert (await victim.get(r.headers['location'])).status_code == 400
    asyncio.run(run())


def test_connections_from_one_oauth_client_have_distinct_subjects_and_isolated_site_sessions(tmp_path):
    env = Env(tmp_path)
    site = env.site.origin

    async def run():
        async with env.running() as app:
            client, a = await connect(app)
            _, b = await connect(app, client, state='state-2')
            assert a['access_token'] != b['access_token']
            subjects = env.rows('SELECT subject, client FROM oauth_connections')
            assert len(subjects) == 2 and {s[1] for s in subjects} == {client['client_id']} and subjects[0][0] != subjects[1][0]
            await website_login(app, a['access_token'], 'alice@example.com')
            async with mcp(app, a['access_token']) as ca, mcp(app, b['access_token']) as cb:
                assert (await call(ca, 'auth_status', website=site))['status'] == 'authenticated'
                assert (await call(cb, 'auth_status', website=site))['status'] == 'login_required'
                assert (await call(cb, 'search', website=site, query='network'))['status'] == 'login_required'
                assert (await call(cb, 'fetch', url=site + '/docs/network.htm'))['status'] == 'login_required'
                assert (await call(ca, 'search', website=site, query='network'))['results'][0]['title'] == 'Network alice'
            await website_login(app, b['access_token'], 'bob@example.com')
            async with mcp(app, a['access_token']) as ca, mcp(app, b['access_token']) as cb:
                assert (await call(cb, 'fetch', url=site + '/docs/network.htm'))['text'].endswith('bob at docs.example.com')
                assert (await call(ca, 'fetch', url=site + '/docs/network.htm'))['text'].endswith('alice at docs.example.com')
            profiles = list(env.root.glob('*.profile'))
            assert len(profiles) == 2 and len({p.name.split('-')[0] for p in profiles}) == 2
            # a brand-new connection, even from the same OAuth client, cannot recover either session
            _, c = await connect(app, client, state='state-3')
            async with mcp(app, c['access_token']) as cc:
                assert (await call(cc, 'auth_status', website=site))['status'] == 'login_required'
    asyncio.run(run())


def test_access_and_refresh_tokens_rotate_expire_and_keep_an_absolute_connection_lifetime(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client, t1 = await connect(app)
            assert t1['expires_in'] == 900 and t1['token_type'].lower() == 'bearer' and t1['scope'] == 'web:read'
            assert await accepted(app, t1['access_token'])
            flipped = t1['access_token'][:-1] + ('A' if t1['access_token'][-1] != 'A' else 'B')
            assert not await accepted(app, flipped)
            assert not await accepted(app, t1['refresh_token'])  # a refresh token is not an access token
            r = await refresh(app, client, t1['refresh_token'])
            assert r.status_code == 200
            t2 = r.json()
            assert t2['access_token'] != t1['access_token'] and t2['refresh_token'] != t1['refresh_token']
            assert not await accepted(app, t1['access_token'])  # rotation retires the previous pair
            assert (await refresh(app, client, t1['refresh_token'])).status_code == 400
            assert (await refresh(app, client, t2['refresh_token'], scope='web:read admin')).status_code == 400
            other = await new_client(app, OTHER_CALLBACK)
            assert (await refresh(app, other, t2['refresh_token'])).status_code == 400
            assert await accepted(app, t2['access_token'])

            clock.advance(901)
            assert not await accepted(app, t2['access_token'])
            r = await refresh(app, client, t2['refresh_token'])
            assert r.status_code == 200
            t3 = r.json()
            assert await accepted(app, t3['access_token'])

            # refresh never extends the 30-day absolute lifetime measured from the original approval
            clock.advance(30 * 86400 - 901 - 100 - 3)
            r = await refresh(app, client, t3['refresh_token'])
            assert r.status_code == 200 and r.json()['expires_in'] <= 103
            t4 = r.json()
            clock.advance(200)
            assert not await accepted(app, t4['access_token'])
            assert (await refresh(app, client, t4['refresh_token'])).status_code == 400
    asyncio.run(run())


def test_revoked_connection_loses_tokens_in_flight_login_grants_and_saved_profile(tmp_path):
    env = Env(tmp_path)
    site = env.site.origin

    async def revoke(app, client, token, with_secret_field=False):
        data = {'token': token, 'client_id': client['client_id'], **({'client_secret': ''} if with_secret_field else {})}
        async with web(app) as h:
            return await h.post('/revoke', data=data)

    async def run():
        async with env.running() as app:
            client, a = await connect(app)
            other, _ = await connect(app, redirect=OTHER_CALLBACK, state='state-other')
            await website_login(app, a['access_token'], 'alice@example.com')
            assert len(list(env.root.glob('*.profile'))) == 1
            # a different OAuth client cannot revoke this connection
            assert (await revoke(app, other, a['access_token'])).status_code == 200
            assert await accepted(app, a['access_token'])

            _, b = await connect(app, client, state='state-b')
            _, c = await connect(app, client, state='state-c')
            async with mcp(app, b['access_token']) as cb:
                grant_b = (await call(cb, 'authenticate', website=site))['login_url'].split('#', 1)[1]
            async with mcp(app, c['access_token']) as cc:
                grant_c = (await call(cc, 'authenticate', website=site))['login_url'].split('#', 1)[1]
            async with web(app) as human:
                assert (await human.post('/handoff/redeem', json={}, headers={'Origin': BASE, 'Authorization': 'Bearer ' + grant_b})).status_code == 200
                act = {'json': {'action': 'view'}, 'headers': {'Origin': BASE}}
                assert (await human.post('/handoff/action', **act)).status_code == 200

                assert (await revoke(app, client, a['refresh_token'])).status_code == 200  # public client: no secret field
                assert (await revoke(app, client, b['access_token'])).status_code == 200
                assert (await revoke(app, client, c['access_token'], with_secret_field=True)).status_code == 200
                for t in (a, b, c):
                    assert not await accepted(app, t['access_token'])
                    assert (await refresh(app, client, t['refresh_token'])).status_code == 400
                assert (await human.post('/handoff/action', **act)).status_code == 403  # in-flight login is dead
            async with web(app) as fresh:
                assert (await fresh.post('/handoff/redeem', json={}, headers={'Origin': BASE, 'Authorization': 'Bearer ' + grant_c})).status_code == 403
            for _ in range(40):  # background cleanup runs every 5 seconds
                if not list(env.root.glob('*.profile')):
                    break
                await asyncio.sleep(.5)
            assert not list(env.root.glob('*.profile'))
            _, d = await connect(app, client, state='state-d')
            async with mcp(app, d['access_token']) as cd:
                assert (await call(cd, 'auth_status', website=site))['status'] == 'login_required'
    asyncio.run(run())


def test_restart_restores_connection_tokens_codes_and_encrypted_website_session(tmp_path):
    env = Env(tmp_path)
    site = env.site.origin
    saved = {}

    async def run():
        async with env.running() as app1:
            client, t = await connect(app1)
            await website_login(app1, t['access_token'], 'alice@example.com')
            verifier, challenge = pkce()
            saved.update(client=client, tokens=t, verifier=verifier,
                         code=await authorize_code(app1, client['client_id'], challenge, state='after-restart'))
            async with web(app1) as browser:
                r = await browser.get('/authorize', params=authorize_params(client['client_id'], challenge, state='unfinished'))
                saved['unfinished'] = r.headers['location']
        async with env.running() as app2:
            t, client = saved['tokens'], saved['client']
            assert await accepted(app2, t['access_token'])
            async with mcp(app2, t['access_token']) as c:
                assert (await call(c, 'auth_status', website=site))['status'] == 'authenticated'
                assert (await call(c, 'search', website=site, query='network'))['results'][0]['title'] == 'Network alice'
            assert (await refresh(app2, client, t['refresh_token'])).status_code == 200
            r = await token_request(app2, grant_type='authorization_code', client_id=client['client_id'], code=saved['code'],
                                    code_verifier=saved['verifier'], redirect_uri=CALLBACK, resource=RESOURCE)
            assert r.status_code == 200
            async with web(app2) as browser:  # unfinished consent screens are in memory only
                assert (await browser.get(saved['unfinished'])).status_code == 400
    asyncio.run(run())
    assert (env.root / 'identities.sqlite').stat().st_mode & 0o077 == 0


def test_website_session_expiry_and_logout_are_per_connection_and_revoke_login_links(tmp_path):
    env = Env(tmp_path)
    site = env.site.origin

    async def run():
        async with env.running() as app:
            client, a = await connect(app)
            _, b = await connect(app, client, state='state-b')
            _, c = await connect(app, client, state='state-c')
            await website_login(app, a['access_token'], 'alice@example.com')
            await website_login(app, b['access_token'], 'bob@example.com')
            async with mcp(app, a['access_token']) as ca, mcp(app, b['access_token']) as cb:
                env.fixture.expired.add((SITE_HOST, 'alice'))  # the website itself ended alice's session
                assert (await call(ca, 'auth_status', website=site))['status'] == 'login_required'
                assert len(list(env.root.glob('*.profile'))) == 1  # expired profile removed, bob untouched
                assert (await call(cb, 'auth_status', website=site))['status'] == 'authenticated'
                env.fixture.expired.discard((SITE_HOST, 'alice'))
            await website_login(app, a['access_token'], 'alice@example.com')  # re-authentication works
            async with mcp(app, a['access_token']) as ca, mcp(app, b['access_token']) as cb:
                assert (await call(cb, 'logout', website=site))['status'] == 'logged_out'
                assert (await call(cb, 'auth_status', website=site))['status'] == 'login_required'
                assert (await call(ca, 'auth_status', website=site))['status'] == 'authenticated'
            assert len(list(env.root.glob('*.profile'))) == 1 and await accepted(app, b['access_token'])  # logout is not revocation
            async with mcp(app, c['access_token']) as cc:
                link = (await call(cc, 'authenticate', website=site))['login_url']
                assert (await call(cc, 'logout', website=site))['status'] == 'logged_out'
            async with web(app) as human:
                r = await human.post('/handoff/redeem', json={}, headers={'Origin': BASE, 'Authorization': 'Bearer ' + link.split('#', 1)[1]})
                assert r.status_code == 403
    asyncio.run(run())


def test_no_secret_material_in_logs_or_plaintext_state(tmp_path, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    env = Env(tmp_path)
    secrets_seen = {}

    async def run():
        async with env.running() as app:
            client = await new_client(app, token_endpoint_auth_method='client_secret_post')
            verifier, challenge = pkce()
            secrets_seen.update(client_secret=client['client_secret'], verifier=verifier)
            async with web(app) as browser:
                r = await browser.get('/authorize', params=authorize_params(client['client_id'], challenge))
                location = r.headers['location']
                secrets_seen['request'] = request_id(location)
                assert (await browser.get(location)).status_code == 200
                secrets_seen['consent_cookie'] = next(iter(browser.cookies.jar)).value
                done = await browser.post('/connect', data={'request': request_id(location), 'decision': 'approve'}, headers={'Origin': BASE})
                secrets_seen['code'] = parse_qs(urlsplit(done.headers['location']).query)['code'][0]
            r = await token_request(app, grant_type='authorization_code', client_id=client['client_id'], client_secret=client['client_secret'],
                                    code=secrets_seen['code'], code_verifier=verifier, redirect_uri=CALLBACK, resource=RESOURCE)
            assert r.status_code == 200, r.text
            tokens = r.json()
            secrets_seen.update(access=tokens['access_token'], refresh=tokens['refresh_token'])
            secrets_seen.update(await website_login(app, tokens['access_token'], 'alice@example.com'))
            async with mcp(app, tokens['access_token']) as c:
                await call(c, 'search', website=env.site.origin, query='network')
            assert (await refresh(app, client, tokens['refresh_token'], client_secret=client['client_secret'])).status_code == 200
    asyncio.run(run())
    assert all(len(v) >= 20 for v in secrets_seen.values())
    assert 'handoff event=' in caplog.text  # the audit really observed this flow's log output
    out = capsys.readouterr()
    blob = caplog.text + out.out + out.err
    for name, value in {**secrets_seen, 'email': 'alice@example.com', 'otp': '123456', 'site cookie': 'session=alice'}.items():
        assert value not in blob, f'{name} leaked into logs'
    stored = [env.root / 'identities.sqlite', *env.root.glob('*.profile')]
    for path in stored:
        data = path.read_bytes()
        for name in ('client_secret', 'verifier', 'request', 'consent_cookie', 'code', 'access', 'refresh', 'grant', 'login_cookie'):
            assert secrets_seen[name].encode() not in data, f'{name} stored in plaintext in {path.name}'
        assert b'alice@example.com' not in data and b'session=' not in data, path.name


def test_registration_flood_is_bounded_recovers_without_operator_and_spares_connected_users(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client, tokens = await connect(app)
            created = 0
            async with web(app) as h:
                while True:
                    r = await h.post('/register', json={**REGISTRATION, 'redirect_uris': [CALLBACK]})
                    if r.status_code != 201:
                        break
                    created += 1
                    assert created < 500, 'registration is unbounded'
                assert r.status_code == 400 and 150 <= created <= 400, (created, r.text)
            # anonymous exhaustion must never affect people who are already connected
            assert await accepted(app, tokens['access_token'])
            r = await refresh(app, client, tokens['refresh_token'])
            assert r.status_code == 200
            tokens = r.json()
            # ...and must recover by itself once the flood stops; no operator action or 90-day wait
            clock.advance(2 * 3600)
            async with web(app) as h:
                r = await h.post('/register', json={**REGISTRATION, 'redirect_uris': [OTHER_CALLBACK]})
                assert r.status_code == 201, 'registration stayed exhausted after the flood ended'
            assert (await refresh(app, client, tokens['refresh_token'])).status_code == 200  # the connected client survived
            assert env.rows('SELECT count(*) FROM oauth_clients')[0][0] <= 5  # abandoned registrations were reclaimed
    asyncio.run(run())


def test_pending_authorization_state_is_bounded_and_recovers(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client = await new_client(app)
            _, challenge = pkce()
            async with web(app) as h:
                outcomes = []
                for i in range(120):
                    r = await h.get('/authorize', params=authorize_params(client['client_id'], challenge, state=f's{i}'))
                    outcomes.append(r.headers['location'])
                admitted = [o for o in outcomes if '/connect?request=' in o]
                refused = [o for o in outcomes if 'error=temporarily_unavailable' in o]
                assert 60 <= len(admitted) <= 100 and len(admitted) + len(refused) == 120, (len(admitted), len(refused))
                clock.advance(301)
                r = await h.get('/authorize', params=authorize_params(client['client_id'], challenge, state='recovered'))
                assert '/connect?request=' in r.headers['location']
    asyncio.run(run())


def test_live_connections_are_bounded_and_capacity_frees_on_revocation(tmp_path, monkeypatch):
    monkeypatch.setattr(connection_oauth, 'MAX_CONNECTIONS', 3, raising=False)
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client = await new_client(app)
            conns = [(await connect(app, client, state=f's{i}'))[1] for i in range(3)]
            _, challenge = pkce()
            async with web(app) as browser:
                r = await browser.get('/authorize', params=authorize_params(client['client_id'], challenge, state='over'))
                assert '/connect?request=' not in r.headers['location'], 'connection capacity must be enforced before consent'
                assert 'temporarily_unavailable' in r.headers['location']
            assert await accepted(app, conns[0]['access_token'])  # existing connections are unaffected
            async with web(app) as h:
                assert (await h.post('/revoke', data={'token': conns[0]['refresh_token'], 'client_id': client['client_id']})).status_code == 200
            await connect(app, client, state='after-revoke')  # revocation immediately frees capacity
    asyncio.run(run())


def test_connections_never_used_are_reclaimed_but_used_ones_keep_their_lifetime(tmp_path, clock):
    env = Env(tmp_path)

    async def run():
        async with env.running() as app:
            client, used = await connect(app)
            _, unused = await connect(app, client, state='state-2')
            assert await accepted(app, used['access_token'])  # a real MCP request marks the connection as used
            clock.advance(25 * 3600)
            assert (await refresh(app, client, unused['refresh_token'])).status_code == 400, 'abandoned connection was kept'
            r = await refresh(app, client, used['refresh_token'])
            assert r.status_code == 200 and await accepted(app, r.json()['access_token'])
    asyncio.run(run())


def tls_material(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'browser.example.com')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('browser.example.com')]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    keyfile, certfile = directory / 'server.key', directory / 'server.crt'
    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return certfile, keyfile, base64.b64encode(hashlib.sha256(spki).digest()).decode()


@asynccontextmanager
async def serve_tls(app, certfile, keyfile):
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen(128)
    server = uvicorn.Server(uvicorn.Config(app, log_level='error', access_log=False, lifespan='off', proxy_headers=False,
                                           ssl_certfile=str(certfile), ssl_keyfile=str(keyfile)))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if server.started:
                break
            if task.done():
                await task
            await asyncio.sleep(.03)
        assert server.started
        yield sock.getsockname()[1]
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 10)
        sock.close()


def test_real_chromium_consent_screen_approve_deny_and_browser_binding(tmp_path):
    assert CHROME and os.path.isfile(CHROME)
    env = Env(tmp_path)
    certfile, keyfile, spki = tls_material(tmp_path)

    async def run():
        async with env.running() as app:
            client = await new_client(app)
            verifier, challenge = pkce()
            async with serve_tls(app, certfile, keyfile) as port:
                async with async_playwright() as pw:
                    browser = await pw.chromium.launch(
                        executable_path=CHROME, headless=True, chromium_sandbox=SANDBOX,
                        args=[f'--host-resolver-rules=MAP browser.example.com 127.0.0.1:{port}',
                              '--ignore-certificate-errors-spki-list=' + spki])
                    try:
                        async def new_page():
                            context = await browser.new_context()
                            await context.route('https://chatgpt.com/**', lambda route: route.fulfill(
                                status=200, content_type='text/plain', body='client callback'))
                            page = await context.new_page()
                            page.problems = []
                            page.on('console', lambda m: page.problems.append(m.text))
                            page.on('request', lambda r: r.method == 'POST' and page.problems.append(f'POST {r.url} origin={r.headers.get("origin")} sec-fetch-site={r.headers.get("sec-fetch-site")}'))
                            return page

                        async def follow(page, label):
                            try:
                                await page.wait_for_url(re.compile(r'^https://chatgpt\.com/connector/oauth/'), timeout=8000)
                            except Exception:
                                pytest.fail(f'{label}: consent redirect did not reach the client callback; url={page.url} console={page.problems}')
                            return parse_qs(urlsplit(page.url).query)

                        page = await new_page()
                        await page.goto(BASE + '/authorize?' + urlencode(authorize_params(client['client_id'], challenge, state='chromium-1')))
                        assert page.url.startswith(BASE + '/connect?request=')
                        assert await page.locator('input').evaluate_all('els => els.map(e => e.type)') == ['hidden']
                        assert await page.locator('input[type=password], input[type=email], input[type=text]').count() == 0
                        consent_url = page.url
                        stranger = await new_page()
                        assert (await stranger.goto(consent_url)).status == 403  # another browser cannot take the request over
                        await page.reload()
                        await page.get_by_role('button', name='Connect').click()
                        q = await follow(page, 'approve')
                        assert q['state'] == ['chromium-1'] and q['iss'] and 'code' in q
                        r = await token_request(app, grant_type='authorization_code', client_id=client['client_id'], code=q['code'][0],
                                                code_verifier=verifier, redirect_uri=CALLBACK, resource=RESOURCE)
                        assert r.status_code == 200, r.text

                        denier = await new_page()
                        await denier.goto(BASE + '/authorize?' + urlencode(authorize_params(client['client_id'], challenge, state='chromium-2')))
                        await denier.get_by_role('button', name='Cancel').click()
                        q = await follow(denier, 'deny')
                        assert q['error'] == ['access_denied'] and q['state'] == ['chromium-2'] and 'code' not in q
                    finally:
                        await browser.close()
    asyncio.run(run())


def test_staging_launcher_and_ingress_example_never_log_requests_trust_proxy_headers_and_rate_limit():
    root = Path(__file__).resolve().parents[1]
    launcher = (root / 'scripts' / 'run-http-staging.sh').read_text()
    assert '--no-access-log' in launcher and '--no-proxy-headers' in launcher
    nginx = (root / 'config' / 'nginx-staging.example.conf').read_text()
    assert 'access_log off' in nginx and 'proxy_set_header X-Forwarded-For ""' in nginx
    assert 'limit_req_zone' in nginx and 'limit_req ' in nginx, 'public OAuth endpoints need ingress rate limits'
