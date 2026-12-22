"""Registrations that have not proven their address yet.

`/email/register` used to create the account before the mailed code was
checked. That made the address itself the credential: whoever typed
`OWNER_EMAIL` first owned the deployment, and the real owner was left with
`jiny_ucet` on every provider and a password that did not match. The fix is
to write nothing account-shaped until the code comes back.

A `PendingSignup` row is the waiting room. It holds the address, the scrypt
password hash and the same hashed code/deadline/attempt fields as an
`EmailChallenge`, so `app.auth.challenges` does the checking. On success
`/email/verify` calls `identities.resolve()`, which applies the owner rules
and creates the single account; on failure the row expires like a challenge.

The row is never a way in. It has no `user_id`, nothing reads it as a
credential, and `/email/login` cannot see it. It only becomes an account after
the code mailed to the address has been typed back.
"""

from sqlmodel import Session, select

from app.auth import challenges, core
from app.models.auth import PendingSignup, utcnow


def create(session: Session, email: str, password_hash: str) -> tuple[PendingSignup, str]:
    """A pending signup and its plaintext code. The code is never stored.

    Live rows for the same address are kept. Each row's id goes only to the
    browser that registered, and `/email/verify` needs that id along with the
    code. If a later register replaced the row, anyone could re-register the
    owner's address with their own password inside the owner's ten minutes.
    The owner would then type the newest code from their own inbox and create
    the account with the stranger's password. Expired and consumed rows are
    dropped for every address here, since nothing else prunes this table.
    """
    now = utcnow()
    for row in session.exec(select(PendingSignup)).all():
        if row.consumed_at is not None or challenges._aware(row.expires_at) <= now:
            session.delete(row)

    code = challenges.generate_code()
    pending = PendingSignup(
        email=email,
        password_hash=password_hash,
        code_hash=challenges._hash(code),
        expires_at=core.utc_naive(utcnow() + challenges.TTL),
    )
    session.add(pending)
    session.commit()
    session.refresh(pending)
    return pending, code


def load(session: Session, pending_id: int) -> PendingSignup:
    pending = session.get(PendingSignup, pending_id)
    if pending is None:
        raise challenges.ChallengeError("Ověření vypršelo. Zkus registraci znovu.")
    return pending


def challenge_id(pending: PendingSignup) -> int:
    """The `challenge_id` the frontend already knows how to send back.

    Pending signups and mailed challenges live in two tables, each with its own
    sequential id — id 1 exists in both, so the same number would mean two
    different things to `/email/verify` and `/email/resend`. The sign is the
    tag: a mailed challenge keeps its positive id, a pending signup is handed
    out negated. The response shape stays exactly `challenge_id: int`, so no
    payload field and no frontend change is needed, and no id is ambiguous.
    """
    return -pending.id


def pending_id(challenge_id: int) -> int | None:
    """The pending row a negative `challenge_id` refers to, or None."""
    return -challenge_id if challenge_id < 0 else None
