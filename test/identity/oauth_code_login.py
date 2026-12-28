#!/usr/bin/env python3
"""Verify a local password user through the browser authorization-code + PKCE flow.

Usage: oauth_code_login.py <issuer> <username> <password>

Runs the standard sign-in path: authorization request, local login form POST,
consent approval when requested, and code exchange. Exits 0 only when the token
endpoint returns an access token; rejected credentials exit 1.
"""

import base64
import hashlib
import html
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open(opener, request):
    try:
        response = opener.open(request, timeout=10)
        return response.status, response.headers.get("Location", ""), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return error.code, error.headers.get("Location", ""), body


def _url(base, location):
    return urllib.parse.urljoin(base, location)


def _form_endpoint(body, current):
    match = re.search(r'<form[^>]+action="([^"]+)"', body)
    return html.unescape(match.group(1)) if match else current


def _hidden(body, name):
    match = re.search(r'name="' + re.escape(name) + r'"[^>]*value="([^"]*)"', body) or re.search(
        r'value="([^"]*)"[^>]*name="' + re.escape(name) + r'"', body
    )
    return html.unescape(match.group(1)) if match else ""


def _opener(insecure=False):
    handlers = [_NoRedirect(), urllib.request.HTTPCookieProcessor()]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers)


def main():
    if len(sys.argv) != 4:
        print("usage: oauth_code_login.py <issuer> <username> <password>", file=sys.stderr)
        return 2
    issuer, username, password = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    insecure = bool(os.environ.get("OAUTH_LOGIN_INSECURE"))
    redirect_uri = "http://127.0.0.1:55555/callback"
    verifier = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = base64.urlsafe_b64encode(os.urandom(12)).decode().rstrip("=")
    query = urllib.parse.urlencode(
        {
            "client_id": "appmesh-cli",
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    opener = _opener(insecure)

    url = issuer + "/auth?" + query
    data = None
    code = ""
    for _ in range(10):
        request = urllib.request.Request(url, data=data)
        try:
            status, location, body = _open(opener, request)
        except urllib.error.URLError as error:
            print(f"request failed: {error}", file=sys.stderr)
            return 1
        data = None
        if 300 <= status < 400 and location:
            url = _url(url, location)
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme == "http" and parsed.netloc == "127.0.0.1:55555":
                code = urllib.parse.parse_qs(parsed.query).get("code", [""])[0]
                break
            continue
        if status >= 400:
            print(f"authorization failed with HTTP {status}", file=sys.stderr)
            return 1
        if 'name="approval"' in body or "Grant Access" in body:
            url = _url(url, _form_endpoint(body, url))
            data = urllib.parse.urlencode({"req": _hidden(body, "req"), "approval": "approve"}).encode()
            continue
        if 'name="login"' in body and 'name="password"' in body:
            url = _url(url, _form_endpoint(body, url))
            data = urllib.parse.urlencode({"login": username, "password": password}).encode()
            continue
        print("unexpected page in authorization flow", file=sys.stderr)
        return 1

    if not code:
        print("no authorization code returned", file=sys.stderr)
        return 1
    form = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": "appmesh-cli",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        }
    ).encode()
    request = urllib.request.Request(issuer + "/token", data=form)
    try:
        status, _location, body = _open(_opener(insecure), request)
    except urllib.error.URLError as error:
        print(f"token request failed: {error}", file=sys.stderr)
        return 1
    if status != 200 or '"access_token"' not in body:
        print("token exchange did not return an access token", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
