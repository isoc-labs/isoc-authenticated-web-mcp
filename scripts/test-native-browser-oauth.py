#!/usr/bin/env python3
"""Isolated browser acceptance fixture, never connects to the live service or website.

Optional development-only check: use the existing Playwright Python/Chromium
installation. A temporary self-signed TLS certificate is trusted only by
this fixture (SPKI pin); all listeners, tokens and state are ephemeral.
"""
import argparse
import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import queue
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse

from playwright.sync_api import sync_playwright

HOST = "browser.example.test"
BASE = f"https://{HOST}"
RESOURCE = BASE + "/mcp"
SITE = "https://docs.example.test"


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass


@contextlib.contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_tls(root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST},IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    public = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    return tls, ssl.create_default_context(cafile=str(cert)), pin


def proxy_handler(backend_port):
    class Proxy(QuietHandler):
        def forward(self):
            conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=5)
            try:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                headers = {k: v for k, v in self.headers.items()
                           if k.lower() not in ("connection", "host", "content-length", "transfer-encoding")}
                headers["Host"] = HOST
                conn.request(self.command, self.path, body=body, headers=headers)
                response = conn.getresponse()
                data = response.read()
                self.send_response(response.status)
                for k, v in response.getheaders():
                    if k.lower() not in ("connection", "content-length", "transfer-encoding", "server", "date"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                conn.close()
        do_GET = forward
        do_POST = forward
        do_DELETE = forward
    return Proxy


def callback_server(host):
    received = queue.Queue()
    class Callback(QuietHandler):
        def do_GET(self):
            received.put(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Fixture callback received")
    class V6Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
    if host == "[::1]":
        return V6Server(("::1", 0), Callback), received
    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Callback), received


def run(binary, only_host=None):
    with tempfile.TemporaryDirectory(prefix="isoc-native-oauth-") as path:
        root = pathlib.Path(path)
        sites = root / "sites.json"
        sites.write_text(json.dumps([{
            "origin": SITE, "login_path": "/auth/login", "auth_prefix": "/auth/",
            "probe_path": "/docs/home.htm", "document_prefix": "/docs/",
            "content_marker": "Fixture",
        }]))
        backend_port = free_port()
        env = os.environ.copy()
        # Never inherit a deployed policy, client registry or state location.
        for name in list(env):
            if name.startswith("ISOC_"):
                del env[name]
        env.update({
            "ISOC_BASE_URL": BASE, "ISOC_BIND": f"127.0.0.1:{backend_port}",
            "ISOC_STATE_DIR": str(root / "state"), "ISOC_SITES_FILE": str(sites),
            "ISOC_STATIC_CLIENTS": json.dumps([{"client_id": "s_browser_fixture",
                "redirect_uris": ["http://127.0.0.1:8765/oauth/callback"]}]),
        })
        tls, trust, pin = make_tls(root)
        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), proxy_handler(backend_port))
        proxy.socket = tls.wrap_socket(proxy.socket, server_side=True)
        proxy_port = proxy.server_address[1]

        def request(path, data=None, form=False, token=None, expect=200):
            conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=trust, timeout=5)
            headers = {"Host": HOST, "Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": "2025-03-26"}
            if token:
                headers["Authorization"] = "Bearer " + token
            if data is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
                data = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
            try:
                conn.request("POST" if data is not None else "GET", path, body=data, headers=headers)
                response = conn.getresponse()
                body = response.read()
                assert response.status == expect, f"{path}: {response.status} != {expect}"
                return json.loads(body) if body else None
            finally:
                conn.close()

        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([str(binary)], env=env, stdout=log, stderr=log)
            try:
                for _ in range(40):
                    try:
                        with socket.create_connection(("127.0.0.1", backend_port), timeout=.1):
                            break
                    except OSError:
                        if proc.poll() is not None:
                            raise RuntimeError("Fixture server stopped")
                        time.sleep(.1)
                else:
                    raise RuntimeError("Fixture server did not start")
                with serving(proxy), sync_playwright() as pw:
                    assert request("/health")["engine"] == "rust-http"
                    request("/mcp", expect=401)
                    browser = pw.chromium.launch(headless=True, args=[
                        f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{proxy_port}",
                        f"--ignore-certificate-errors-spki-list={pin}",
                        "--no-proxy-server",
                    ])
                    try:
                        for host, pre_registered in [("localhost", False), ("127.0.0.1", False),
                                                     ("[::1]", False), ("127.0.0.1", True)]:
                            if only_host is not None and host != only_host:
                                continue
                            cb, received = callback_server(host)
                            with serving(cb):
                                registered = f"http://{host}/oauth/callback" if host == "localhost" else f"http://{host}:8765/oauth/callback"
                                actual = f"http://{host}:{cb.server_address[1]}/oauth/callback"
                                assert actual != registered
                                client = "s_browser_fixture" if pre_registered else request("/register", {
                                    "redirect_uris": [registered, "https://www.cursor.com/agents/mcp/oauth/callback"] if host == "127.0.0.1" else [registered], "application_type": "native",
                                    "token_endpoint_auth_method": "none",
                                    "grant_types": ["authorization_code", "refresh_token"],
                                    "response_types": ["code"],
                                }, expect=201)["client_id"]
                                verifier = secrets.token_urlsafe(48)
                                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                                state = secrets.token_urlsafe(16)
                                q = urllib.parse.urlencode({
                                    "client_id": client, "redirect_uri": actual,
                                    "response_type": "code", "code_challenge": challenge,
                                    "code_challenge_method": "S256", "state": state,
                                    "resource": RESOURCE,
                                })
                                context = browser.new_context()
                                try:
                                    page = context.new_page()
                                    diagnostics = []
                                    def on_console(message):
                                        if message.type == "error":
                                            # Never emit URLs containing authorization codes or state.
                                            text = message.text.lower()
                                            diagnostics.append("CSP error" if "content security policy" in text or "form-action" in text else "browser console error")
                                    page.on("console", on_console)
                                    page.on("requestfailed", lambda r: diagnostics.append(str(r.failure)))
                                    page.goto(BASE + "/authorize?" + q, wait_until="domcontentloaded", timeout=5000)
                                    assert page.get_by_role("heading", name="Connect an AI client").is_visible()
                                    page.get_by_role("button", name="Approve").click(timeout=5000)
                                    try:
                                        page.wait_for_url(lambda url: url.startswith(actual + "?"), timeout=5000)
                                    except Exception:
                                        current = urllib.parse.urlsplit(page.url)
                                        print(f"Callback navigation failure: scheme={current.scheme}, host={current.netloc}, path={current.path}, listener_received={not received.empty()}, diagnostics={diagnostics}", flush=True)
                                        raise
                                    params = urllib.parse.parse_qs(urllib.parse.urlsplit(received.get(timeout=3)).query)
                                    assert params["state"] == [state] and params["iss"] == [BASE]
                                finally:
                                    context.close()
                                pair = request("/token", {
                                    "grant_type": "authorization_code", "client_id": client,
                                    "code": params["code"][0], "redirect_uri": actual,
                                    "code_verifier": verifier, "resource": RESOURCE,
                                }, form=True)
                                token = pair["access_token"]
                                def rpc(method, params, ident):
                                    return request("/mcp", {"jsonrpc": "2.0", "id": ident,
                                        "method": method, "params": params}, token=token)["result"]
                                rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                    "clientInfo": {"name": "browser-fixture", "version": "1"}}, 1)
                                assert {t["name"] for t in rpc("tools/list", {}, 2)["tools"]} == {
                                    "authenticate", "auth_status", "search", "fetch", "logout"}
                                assert rpc("tools/call", {"name": "auth_status",
                                    "arguments": {"website": SITE}}, 3)["structuredContent"]["status"] == "login_required"
                                request("/revoke", {"client_id": client, "token": pair["refresh_token"]}, form=True)
                                request("/mcp", token=token, expect=401)
                                print(f"PASS {'static' if pre_registered else 'DCR'} {host}: browser callback, PKCE, MCP tools and revoke", flush=True)
                    finally:
                        browser.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--host", choices=["localhost", "127.0.0.1", "[::1]"])
    args = parser.parse_args()
    run(args.binary.resolve(), args.host)
