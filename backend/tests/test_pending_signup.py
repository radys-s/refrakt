"""Security finding #7: an unverified registration cannot claim the owner.

`/email/register` used to create the account before the mailed code was
checked. The first stranger to type `OWNER_EMAIL` with their own password
owned the deployment, and the real owner was left with `jiny_ucet` on every
provider and a password that no longer matched. Now a brand-new address writes
only a `PendingSignup` row; `/email/verify` creates the account once the code
comes back.

Each test fails against the old code: either the account already exists right
after registration, or the owner's own registration is refused.
"""

import re
from datetime import timedelta

import pytest
from sqlmodel import select

from app.auth import challenges, core, identities, throttle
from app.models.auth import AppUser, AuthIdentity, utcnow

ORIGIN = {"Origin": "https://testserver"}
OWNER = "owner@example.com"
PASSWORD_A = "Heslo-utocnika-123"
PASSWORD_B = "Heslo-vlastnika-456"


@pytest.fixture(autouse=True)
def _mail_cooldown():
    """`_last_mailed` is a process dict, not a table; `fresh_db` cannot see it."""
    from app.api import auth as auth_api

    auth_api._last_mailed.clear()
    yield
    auth_api._last_mailed.clear()


@pytest.fixture()
def mailed(monkeypatch):
    sent: list[tuple[str, str]] = []

    async def spy(to, subject, text):
        sent.append((to, text))
        return True

    monkeypatch.setattr("app.mail.send", spy)
    return sent


def _register(client, email: str, password: str):
    return client.post(
        "/api/auth/email/register",
        json={"email": email, "password": password},
        headers=ORIGIN,
    )


def _verify(client, challenge_id: int, code: str):
    return client.post(
        "/api/auth/email/verify",
        json={"challenge_id": challenge_id, "code": code},
        headers=ORIGIN,
    )


def _code(text: str) -> str:
    match = re.search(r"Tvůj kód: (\d{6})", text)
    assert match is not None, text
    return match.group(1)


def _accounts(db):
    db.expire_all()
    return db.exec(select(AppUser)).all(), db.exec(select(AuthIdentity)).all()


def test_registering_a_new_address_creates_no_account_or_identity(client, db, mailed):
    res = _register(client, OWNER, PASSWORD_A)

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["stage"] == "2fa"
    assert body["method"] == "email"
    assert body["challenge_id"] < 0
    assert len(mailed) == 1

    users, linked = _accounts(db)
    assert users == []
    assert linked == []

    # The pending password is not a way in either.
    login = client.post(
        "/api/auth/email/login",
        json={"email": OWNER, "password": PASSWORD_A},
        headers=ORIGIN,
    )
    assert login.status_code == 401


def test_verify_creates_the_account_and_signs_in(client, db, mailed):
    from app.models.auth import PendingSignup

    res = _register(client, OWNER, PASSWORD_A)
    challenge_id = res.json()["challenge_id"]
    code = _code(mailed[0][1])

    pending = db.get(PendingSignup, -challenge_id)
    assert pending is not None
    assert pending.email == OWNER
    assert pending.password_hash != PASSWORD_A
    assert core.verify_passcode(PASSWORD_A, pending.password_hash)

    done = _verify(client, challenge_id, code)
    assert done.status_code == 200, done.text
    assert done.json() == {"authenticated": True}

    db.expire_all()
    user = db.exec(select(AppUser)).one()
    assert user.email == OWNER
    assert user.email_verified is True
    identity = db.exec(select(AuthIdentity)).one()
    assert (identity.provider, identity.subject) == (identities.EMAIL_PROVIDER, OWNER)
    assert core.verify_passcode(PASSWORD_A, identity.secret_hash)
    assert db.get(PendingSignup, -challenge_id) is None

    assert client.get("/api/auth/state").json()["authenticated"] is True


def test_an_unverified_registration_cannot_squat_the_owner_address(client, db, mailed):
    from app.api import auth as auth_api

    # A stranger registers the owner's address first and never proves it.
    squat = _register(client, OWNER, PASSWORD_A)
    assert squat.status_code == 200, squat.text
    users, linked = _accounts(db)
    assert users == []
    assert linked == []

    # The owner registers with their own password. Past the mail cooldown, the
    # stranger registers again, so the newest code in the owner's inbox now
    # belongs to the stranger's row.
    auth_api._last_mailed.clear()
    owner = _register(client, OWNER, PASSWORD_B)
    assert owner.status_code == 200, owner.text
    owner_id = owner.json()["challenge_id"]
    owner_code = _code(mailed[1][1])
    auth_api._last_mailed.clear()
    again = _register(client, OWNER, PASSWORD_A)
    assert again.status_code == 200, again.text
    assert again.json()["challenge_id"] != owner_id

    # The owner's browser still holds its own row and its own code.
    done = _verify(client, owner_id, owner_code)
    assert done.status_code == 200, done.text
    assert done.json() == {"authenticated": True}

    db.expire_all()
    user = db.exec(select(AppUser)).one()
    assert user.email == OWNER
    identity = db.exec(select(AuthIdentity)).one()
    assert identity.subject == OWNER
    assert core.verify_passcode(PASSWORD_B, identity.secret_hash)
    assert not core.verify_passcode(PASSWORD_A, identity.secret_hash)

    # No `jiny_ucet`: the owner's password starts an ordinary sign-in.
    auth_api._last_mailed.clear()
    login = client.post(
        "/api/auth/email/login",
        json={"email": OWNER, "password": PASSWORD_B},
        headers=ORIGIN,
    )
    assert login.status_code == 200, login.text
    assert login.json()["stage"] == "2fa"
    assert "jiny_ucet" not in login.text


def test_an_expired_pending_signup_cannot_be_verified(client, db, mailed):
    from app.models.auth import PendingSignup

    res = _register(client, OWNER, PASSWORD_A)
    challenge_id = res.json()["challenge_id"]
    code = _code(mailed[0][1])

    pending = db.get(PendingSignup, -challenge_id)
    assert pending is not None
    pending.expires_at = utcnow() - timedelta(minutes=1)
    db.add(pending)
    db.commit()

    resent = client.post(
        "/api/auth/email/resend",
        json={"challenge_id": challenge_id},
        headers=ORIGIN,
    )
    assert resent.status_code == 410
    assert len(mailed) == 1

    done = _verify(client, challenge_id, code)
    assert done.status_code == 401
    users, linked = _accounts(db)
    assert users == []
    assert linked == []


def test_resend_rotates_the_pending_code_without_extending_it(client, db, mailed):
    from app.models.auth import PendingSignup

    res = _register(client, OWNER, PASSWORD_A)
    challenge_id = res.json()["challenge_id"]
    first_code = _code(mailed[0][1])

    pending = db.get(PendingSignup, -challenge_id)
    deadline = challenges._aware(pending.expires_at)
    pending.last_sent_at = utcnow() - timedelta(seconds=31)
    pending.attempts = 3
    db.add(pending)
    db.commit()
    from app.api import auth as auth_api

    auth_api._last_mailed.clear()

    resent = client.post(
        "/api/auth/email/resend",
        json={"challenge_id": challenge_id},
        headers=ORIGIN,
    )
    assert resent.status_code == 200, resent.text
    assert len(mailed) == 2
    second_code = _code(mailed[1][1])

    db.expire_all()
    row = db.get(PendingSignup, -challenge_id)
    assert challenges._aware(row.expires_at) == deadline
    assert row.attempts == 3
    assert row.code_hash == challenges._hash(second_code)

    if first_code != second_code:
        assert _verify(client, challenge_id, first_code).status_code == 401
    done = _verify(client, challenge_id, second_code)
    assert done.status_code == 200, done.text


def test_wrong_codes_burn_a_pending_signup(client, db, mailed):
    from app.models.auth import PendingSignup

    res = _register(client, OWNER, PASSWORD_A)
    challenge_id = res.json()["challenge_id"]
    code = _code(mailed[0][1])
    wrong = "000000" if code != "000000" else "111111"

    for attempt in range(5):
        failed = _verify(client, challenge_id, wrong)
        assert failed.status_code == 401, (attempt, failed.text)

    db.expire_all()
    assert db.get(PendingSignup, -challenge_id) is None
    assert db.exec(select(AppUser)).all() == []

    throttle.reset(db)
    assert _verify(client, challenge_id, code).status_code == 401
    assert db.exec(select(AppUser)).all() == []


def _resend(client, challenge_id: int):
    return client.post(
        "/api/auth/email/resend", json={"challenge_id": challenge_id}, headers=ORIGIN
    )


def _age_all_pending(db):
    from app.models.auth import PendingSignup

    for row in db.exec(select(PendingSignup)).all():
        row.last_sent_at = utcnow() - timedelta(seconds=31)
        db.add(row)
    db.commit()


def test_stacked_pending_rows_do_not_multiply_resent_mail(client, db, mailed):
    """Each live row has its own resend clock; the address cooldown caps them all."""
    from app.api import auth as auth_api

    ids = []
    for _ in range(3):
        auth_api._last_mailed.clear()
        ids.append(_register(client, OWNER, PASSWORD_A).json()["challenge_id"])
    _age_all_pending(db)
    auth_api._last_mailed.clear()
    before = len(mailed)

    statuses = [_resend(client, cid).status_code for cid in ids]
    assert statuses == [200, 429, 429]
    assert len(mailed) == before + 1


def test_a_pending_row_gets_no_mail_once_the_address_has_an_account(client, db, mailed):
    from app.api import auth as auth_api

    stranger = _register(client, OWNER, PASSWORD_A).json()["challenge_id"]
    auth_api._last_mailed.clear()
    owner = _register(client, OWNER, PASSWORD_B).json()["challenge_id"]
    assert _verify(client, owner, _code(mailed[-1][1])).status_code == 200

    _age_all_pending(db)
    auth_api._last_mailed.clear()
    before = len(mailed)
    assert _resend(client, stranger).status_code == 410
    assert len(mailed) == before
