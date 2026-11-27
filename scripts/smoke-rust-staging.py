#!/usr/bin/env python3
"""Synthetic public HTTPS protocol smoke. No real email, OTP or account data.
Never follows an AI callback, sends a website form, or prints tokens/cookies.
"""
import argparse
import base64
import hashlib
import http.cookiejar
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def run(base):
    parsed = urllib.parse.urlsplit(base)
    assert parsed.scheme == "https" and not parsed.path and not parsed.query and not parsed.fragment
    resource = base + "/mcp"
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}))
    def request(path, *, data=None, form=False, origin=False, token=None, expect=200):
        h = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-03-26"}
        if origin:
            h.update({"Origin": base, "Sec-Fetch-Site": "same-origin"})
        if token:
            h["Authorization"] = "Bearer " + token
        if data is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
            data = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
        req = urllib.request.Request(base + path, data=data, headers=h)
        try:
            res = opener.open(req, timeout=25)
        except urllib.error.HTTPError as e:
            res = e
        with res:
            assert res.status == expect, f"{path.split('?')[0]}: expected {expect}, got {res.status}"
            return res.headers, res.read(256 * 1024)
    def obj(*a, **kw):
        return json.loads(request(*a, **kw)[1])
    def rpc(method, params, token, seq):
        return obj("/mcp", data={"jsonrpc":"2.0","id":seq,"method":method,"params":params}, token=token)["result"]
    def tool(name, args, token, seq):
        return rpc("tools/call", {"name":name,"arguments":args}, token, seq)["structuredContent"]
    assert obj("/health")["engine"] == "rust-http"
    assert obj("/.well-known/oauth-protected-resource/mcp")["resource"] == resource
    meta = obj("/.well-known/oauth-authorization-server")
    assert meta["issuer"] == base and "none" in meta["token_endpoint_auth_methods_supported"]
    h, _ = request("/mcp", expect=401)
    assert "resource_metadata" in h["WWW-Authenticate"]
    print("PASS HTTPS health, discovery, unauthorized challenge")
    callback = "https://chatgpt.com/connector/oauth/isoc-smoke-fixture"
    c = obj("/register", data={"redirect_uris":[callback],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}, expect=201)["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(16)
    h, _ = request("/authorize?" + urllib.parse.urlencode({"client_id":c,"redirect_uri":callback,"response_type":"code","code_challenge":challenge,"code_challenge_method":"S256","resource":resource,"scope":"web:read","state":state}), expect=302)
    consent = h["Location"]
    assert consent.startswith("/connect?request=")
    h, body = request(consent)
    assert h["Referrer-Policy"] == "same-origin"
    assert b"Connect an AI client" in body and "https://chatgpt.com" in h["Content-Security-Policy"]
    assert any(x.name.startswith("__Host-isoc-") and x.secure for x in jar)
    request_id = urllib.parse.parse_qs(urllib.parse.urlsplit(consent).query)["request"][0]
    h, _ = request("/connect", data={"request":request_id,"decision":"approve"}, form=True, origin=True, expect=302)
    target = urllib.parse.urlsplit(h["Location"])
    assert target.scheme == "https" and target.netloc == "chatgpt.com" and target.path == urllib.parse.urlsplit(callback).path
    q = urllib.parse.parse_qs(target.query)
    assert q["state"] == [state] and q["iss"] == [base]
    pair = obj("/token", data={"grant_type":"authorization_code","client_id":c,"code":q["code"][0],"redirect_uri":callback,"code_verifier":verifier,"resource":resource}, form=True)
    token = pair["access_token"]
    print("PASS synthetic OAuth registration, consent, PKCE token exchange; no external callback followed")
    rpc("initialize", {"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"synthetic-smoke","version":"1"}}, token, 1)
    tools = rpc("tools/list", {}, token, 2)["tools"]
    assert {t["name"] for t in tools} == {"authenticate","auth_status","search","fetch","logout"}
    assert all(t["_meta"]["securitySchemes"] == [{"type":"oauth2","scopes":["web:read"]}] for t in tools)
    site = "https://docs.stellarcyber.ai"
    assert tool("auth_status", {"website":site}, token, 3)["status"] == "login_required"
    grant = tool("authenticate", {"website":site}, token, 4)["login_url"]
    assert grant.startswith(base + "/login#")
    view = obj("/handoff/redeem", data={"grant":urllib.parse.urlsplit(grant).fragment}, origin=True)
    assert view["status"] == "in_progress" and any(f["kind"] == "email" for f in view["fields"])
    restored = obj("/handoff/action", data={"action":"view"}, origin=True)
    assert restored["status"] == "in_progress"
    assert obj("/handoff/action", data={"action":"cancel"}, origin=True)["status"] == "cancelled"
    assert tool("auth_status", {"website":site}, token, 5)["status"] == "login_required"
    request("/revoke", data={"client_id":c,"token":pair["refresh_token"]}, form=True)
    request("/mcp", token=token, expect=401)
    print("PASS MCP five tools, real Stellar GET-only login handoff, resume/cancel, revocation; no OTP sent")
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("base", help="Development HTTPS origin only")
    a = p.parse_args()
    run(a.base)
