"""Security finding #8: a mailed challenge could be revived forever.

`POST /email/resend` never checked expiry, and `challenges.rotate_code`
extended `expires_at` by a full TTL and reset `attempts` to zero on every
resend. Together they let anyone with an old challenge id — or one they
waited out — send mail for an expired challenge as often as the 30 s
cooldown allowed, and every click renewed the guess window. Each test here
fails against the code before the fix.
"""

from datetime import timedelta
from time import time_ns

from sqlmodel import Session

from app.auth import challenges
from app.db import engine
from app.models.auth import AppUser, EmailChallenge, utcnow

ORIGIN = {"Origin": "https://testserver"}


def _challenge(db, expired: bool = False, attempts: int = 0) -> EmailChallenge:
    """A challenge row the way the app creates one, optionally backdated."""
    user = AppUser(provider="email", subject=f"resend-{time_ns()}@example.com")
    db.add(user)
    db.commit()
    db.refresh(user)

    challenge = EmailChallenge(
        user_id=user.id,
        purpose=challenges.PURPOSE_LOGIN,
        code_hash=challenges._hash("123456"),
        email=user.subject,
        expires_at=utcnow() + timedelta(minutes=1 if not expired else -1),
        attempts=attempts,
        last_sent_at=utcnow() - timedelta(minutes=1),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return challenge


def _resend(client, challenge_id, monkeypatch) -> tuple[int, list[str]]:
    sent: list[str] = []

    async def spy(to, subject, text):
        sent.append(to)
        return True

    monkeypatch.setattr("app.mail.send", spy)
    res = client.post(
        "/api/auth/email/resend",
        json={"challenge_id": challenge_id},
        headers=ORIGIN,
    )
    return res.status_code, sent


def test_resending_an_expired_challenge_is_refused_and_sends_no_mail(
    client, db, monkeypatch
):
    """The challenge's life ends at `expires_at`. Without the check the resend
    route mailed a fresh code and `rotate_code` pushed `expires_at` out again —
    an expired code that never actually died."""
    challenge = _challenge(db, expired=True)
    status, sent = _resend(client, challenge.id, monkeypatch)

    assert status == 410
    assert sent == []


def test_resending_does_not_move_the_deadline_later(client, db, monkeypatch):
    """A resend must not extend the challenge's life, otherwise the same
    request keeps it alive forever, one TTL at a time."""
    challenge = _challenge(db)
    deadline = challenges._aware(challenge.expires_at)

    status, sent = _resend(client, challenge.id, monkeypatch)

    assert status == 200
    assert len(sent) == 1
    # The deadline is the one the row started with: no extension. The route
    # and this fixture use two sessions, so re-read through a fresh one to
    # see what the route actually wrote.
    with Session(engine) as s:
        row = s.get(EmailChallenge, challenge.id)
        assert row is not None
        assert challenges._aware(row.expires_at) == deadline


def test_resending_does_not_reset_the_guess_limit(client, db, monkeypatch):
    """Four wrong guesses leave the row one burn away from deletion. Resetting
    `attempts` on every resend hands the attacker a fresh five tries each
    time — the limit the row exists to enforce."""
    challenge = _challenge(db, attempts=4)

    status, sent = _resend(client, challenge.id, monkeypatch)

    assert status == 200
    assert len(sent) == 1
    with Session(engine) as s:
        row = s.get(EmailChallenge, challenge.id)
        assert row is not None
        assert row.attempts == 4
