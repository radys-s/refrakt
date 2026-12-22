"""Security finding #9: per-IP limits must not be keyed on a client-written address.

On Render, uvicorn runs with `--forwarded-allow-ips='*'` and takes the leftmost
`X-Forwarded-For` entry, which the client writes. Every throttle and rate limit
keyed on it was client-chosen. `client_ip` trusts exactly one hop: the
rightmost entry, the one Render's proxy appends.
"""

from starlette.requests import Request

from app.auth import throttle
from app.config import settings

ORIGIN = {"Origin": "https://testserver"}


def _request(forwarded: str | None, peer: str = "10.0.0.1") -> Request:
    headers = [] if forwarded is None else [(b"x-forwarded-for", forwarded.encode())]
    return Request({"type": "http", "headers": headers, "client": (peer, 1234)})


def test_public_mode_takes_the_hop_the_proxy_appended(monkeypatch):
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", True)
    assert client_ip(_request("6.6.6.6, 1.2.3.4")) == "1.2.3.4"
    assert client_ip(_request(" 1.2.3.4 ")) == "1.2.3.4"
    assert client_ip(_request(None)) == "10.0.0.1"
    assert client_ip(_request(" , ")) == "10.0.0.1"


def test_local_mode_ignores_the_header(monkeypatch):
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", False)
    assert client_ip(_request("6.6.6.6, 1.2.3.4", peer="127.0.0.1")) == "127.0.0.1"


def test_a_spoofed_leftmost_entry_does_not_buy_a_fresh_bucket(client, db, monkeypatch):
    monkeypatch.setattr(settings, "public_mode", True)
    throttle.reset(db)
    for n in range(throttle.FREE_ATTEMPTS + 1):
        client.post(
            "/api/auth/email/login",
            json={"email": "nobody@example.com", "password": "wrong-password-123"},
            headers={**ORIGIN, "X-Forwarded-For": f"6.6.6.{n}, 1.2.3.4"},
        )
    db.expire_all()
    assert throttle.lockout_remaining(db, "1.2.3.4") > 0
    throttle.reset(db)
