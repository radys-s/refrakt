"""A TOTP code must not work twice.

`totp.verify()` compares against every code in the window and forgot which step
it came from, so a code captured from a login screen stayed valid for the rest
of its window — type it twice, in two tabs, or an attacker who saw the phone
unlocked. The fix remembers the last accepted step per user
(`AppUser.totp_last_step`): a code whose matched step is at or below the
watermark is a replay and is refused exactly like a wrong code.
"""

from sqlmodel import Session, select

from app.auth import core, identities
from app.auth import totp
from app.db import engine
from app.models.auth import (
    AppUser,
    EmailChallenge,
)

ORIGIN = {"Origin": "https://testserver"}
OWNER = "owner@example.com"
PASSWORD = "Heslo-k-mailu-123"


def _fresh_user_id() -> int:
    """A confirmed email account whose second factor is a TOTP app."""
    with Session(engine) as session:
        user = identities.resolve(
            session,
            provider=identities.EMAIL_PROVIDER,
            subject=OWNER,
            email=OWNER,
            secret_hash=core.hash_passcode(PASSWORD),
        )
        user.totp_secret = totp.secret()
        user.totp_confirmed = True
        session.add(user)
        session.commit()
        return user.id


def _totp_challenge_id() -> int:
    from app.auth import challenges

    with Session(engine) as session:
        user = session.exec(select(AppUser)).one()
        challenge, _code = challenges.create(
            session, user.id, OWNER, challenges.PURPOSE_TOTP
        )
        return challenge.id


def _verify(client, challenge_id: int, code: str):
    return client.post(
        "/api/auth/totp/verify",
        json={"challenge_id": challenge_id, "code": code},
        headers=ORIGIN,
    )


def _freeze(monkeypatch, now: float) -> None:
    monkeypatch.setattr(totp.time, "time", lambda: now)


def test_the_same_valid_code_is_refused_the_second_time(client, monkeypatch):
    """The whole finding: one code, two uses, the second one must fail like a
    wrong code."""
    user_id = _fresh_user_id()
    with Session(engine) as session:
        secret = session.get(AppUser, user_id).totp_secret
    step = 1_000_000 // totp.PERIOD_SECONDS
    _freeze(monkeypatch, step * totp.PERIOD_SECONDS + 15)
    code = totp.code_at(secret, step)

    first = _verify(client, _totp_challenge_id(), code)
    assert first.status_code == 200, first.text
    assert core.SESSION_COOKIE in first.cookies

    with Session(engine) as session:
        assert session.get(AppUser, user_id).totp_last_step == step

    # A fresh login: the password is checked again, so a fresh challenge.
    second = _verify(client, _totp_challenge_id(), code)
    assert second.status_code == 401
    assert "Nesprávný kód" in second.text
    assert core.SESSION_COOKIE not in second.cookies

    # The replay was counted as a wrong code: the fresh challenge carries one
    # attempt, and the replayed code is still refused on top of that.
    with Session(engine) as session:
        rows = session.exec(
            select(EmailChallenge).where(EmailChallenge.user_id == user_id)
        ).all()
    assert sum(row.attempts for row in rows) == 1
    # A fresh login: the password is checked again, so a fresh challenge.
    third = _verify(client, _totp_challenge_id(), code)
    assert third.status_code == 401
    assert "Nesprávný kód" in third.text


def test_a_code_from_a_later_step_still_works_after_an_earlier_one(
    client, db, monkeypatch
):
    """The watermark must not lock a legitimate user out: the next step's code
    is a different code and must be accepted."""
    user_id = _fresh_user_id()
    with Session(engine) as session:
        secret = session.get(AppUser, user_id).totp_secret
    step = 1_000_000 // totp.PERIOD_SECONDS

    _freeze(monkeypatch, step * totp.PERIOD_SECONDS + 15)
    first = _verify(client, _totp_challenge_id(), totp.code_at(secret, step))
    assert first.status_code == 200, first.text

    # Thirty seconds later: the phone now shows a new code.
    _freeze(monkeypatch, (step + 1) * totp.PERIOD_SECONDS + 15)
    second = _verify(
        client, _totp_challenge_id(), totp.code_at(secret, step + 1)
    )
    assert second.status_code == 200, second.text

    assert db.get(AppUser, user_id).totp_last_step == step + 1


def test_the_migrated_column_exists_on_an_existing_table(tmp_path, monkeypatch):
    """`_migrate()` must add `totp_last_step` to an `appuser` table that was
    built without it — the databases in the wild."""
    import app.db as app_db

    monkeypatch.setattr(
        app_db,
        "engine",
        app_db.create_engine(f"sqlite:///{(tmp_path / 'old.db').as_posix()}"),
    )

    # A pre-feature appuser: only the columns the model had before this change.
    with app_db.engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE appuser ("
            "id INTEGER PRIMARY KEY, provider TEXT, subject TEXT,"
            " email TEXT, display_name TEXT, password_hash TEXT,"
            " created_at TIMESTAMP, email_verified BOOLEAN NOT NULL DEFAULT 0,"
            " totp_secret TEXT, totp_confirmed BOOLEAN NOT NULL DEFAULT 0"
            ")"
        )
        conn.exec_driver_sql(
            "INSERT INTO appuser (provider, subject) VALUES ('email', 'old@x.cz')"
        )

    app_db._migrate()

    with app_db.engine.connect() as conn:
        columns = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(appuser)")}
    assert "totp_last_step" in columns

    # And it must be usable on the old row, not just present.
    with Session(app_db.engine) as session:
        user = session.exec(select(AppUser)).one()
        assert user.totp_last_step is None


def test_two_racing_requests_with_one_code_let_only_one_through():
    """Both requests load the user before either writes. A check on the loaded
    row would see no accepted step in both and let both sign in; the claim has
    to be decided by the database."""
    from app.api.auth import _claim_totp_step

    user_id = _fresh_user_id()
    step = 1_000_000 // totp.PERIOD_SECONDS
    with Session(engine) as first, Session(engine) as second:
        a = first.get(AppUser, user_id)
        b = second.get(AppUser, user_id)
        assert a.totp_last_step is None and b.totp_last_step is None

        assert _claim_totp_step(first, a, step) is True
        assert _claim_totp_step(second, b, step) is False
