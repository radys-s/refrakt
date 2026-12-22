"""Security finding #9: per-IP limits must not be keyed on a client-written address.

On Render, uvicorn runs with `--forwarded-allow-ips='*'` and takes the leftmost
`X-Forwarded-For` entry, which the client writes. Every throttle and rate limit
keyed on it was client-chosen. `client_ip` reads a header the edge proxy
overwrites (`CLIENT_IP_HEADER`) or the entry `TRUSTED_PROXY_HOPS` from the right.
"""

from starlette.requests import Request

from app.auth import throttle
from app.config import settings

ORIGIN = {"Origin": "https://testserver"}


def _request(forwarded: str | None, peer: str = "10.0.0.1", **extra: str) -> Request:
    headers = [] if forwarded is None else [(b"x-forwarded-for", forwarded.encode())]
    headers += [(k.replace("_", "-").encode(), v.encode()) for k, v in extra.items()]
    return Request({"type": "http", "headers": headers, "client": (peer, 1234)})


def test_public_mode_takes_the_hop_the_proxy_appended(monkeypatch):
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", True)
    assert client_ip(_request("6.6.6.6, 1.2.3.4")) == "1.2.3.4"
    assert client_ip(_request(" 1.2.3.4 ")) == "1.2.3.4"
    assert client_ip(_request(None)) == "10.0.0.1"
    assert client_ip(_request(" , ")) == "10.0.0.1"


def test_render_chain_resolves_to_the_visitor(monkeypatch):
    """`<client-written>, <visitor>, <cloudflare>, <render>`, as Render sends it."""
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "client_ip_header", "CF-Connecting-IP")
    monkeypatch.setattr(settings, "trusted_proxy_hops", 3)
    chain = "6.6.6.6, 1.2.3.4, 172.70.0.1, 10.1.0.1"
    assert client_ip(_request(chain, cf_connecting_ip="1.2.3.4")) == "1.2.3.4"
    # Without the header, the third entry from the right.
    assert client_ip(_request(chain)) == "1.2.3.4"


def test_a_short_chain_never_falls_back_to_a_client_written_entry(monkeypatch):
    """A request that skipped Cloudflare carries a chain shorter than the hop count.

    uvicorn's `--proxy-headers --forwarded-allow-ips='*'` has already replaced
    the TCP peer with the leftmost entry, which the client wrote, so the peer is
    no fallback. The rightmost entry was appended by the nearest proxy.
    """
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "client_ip_header", "CF-Connecting-IP")
    monkeypatch.setattr(settings, "trusted_proxy_hops", 3)
    for spoof in ("6.6.6.6", "7.7.7.7"):
        rewritten = _request(f"{spoof}, 10.1.0.1", peer=spoof)
        assert client_ip(rewritten) == "10.1.0.1"


def test_local_mode_ignores_the_header(monkeypatch):
    from app.auth.guard import client_ip

    monkeypatch.setattr(settings, "public_mode", False)
    monkeypatch.setattr(settings, "client_ip_header", "CF-Connecting-IP")
    request = _request("6.6.6.6, 1.2.3.4", peer="127.0.0.1", cf_connecting_ip="6.6.6.6")
    assert client_ip(request) == "127.0.0.1"


def test_a_spoofed_leftmost_entry_does_not_buy_a_fresh_bucket(client, db, monkeypatch):
    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "trusted_proxy_hops", 3)
    throttle.reset(db)
    for n in range(throttle.FREE_ATTEMPTS + 1):
        client.post(
            "/api/auth/email/login",
            json={"email": "nobody@example.com", "password": "wrong-password-123"},
            headers={**ORIGIN, "X-Forwarded-For": f"6.6.6.{n}, 1.2.3.4, 172.70.0.1, 10.1.0.1"},
        )
    db.expire_all()
    assert throttle.lockout_remaining(db, "1.2.3.4") > 0
    throttle.reset(db)
