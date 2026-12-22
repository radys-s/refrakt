"""Sign-in endpoints.

These are the only routes reachable without a session, so they carry the
Origin check themselves and are rate-limited. Everything else in the API sits
behind `app.auth.guard.require_auth`.

Four ways in, all landing on the same single account (see
`app/auth/identities.py` for the rules that keep it single):

* **Access code** — the four-digit lock. `POST /login`.
* **E-mail** — password, then a six-digit code mailed to the address, or a TOTP
  code if an authenticator app is set up. Two steps, and only the second one
  ever mints a session.
* **OAuth** — Google, Microsoft, Apple (OIDC) and GitHub (OAuth 2.0).
* **Recovery code** — one of eight, single use, for when the phone is gone.

The two-step email flow is the part worth being careful about: `/email/login`
checks the password and returns a challenge id, and *only* `/email/verify`
issues cookies. A password alone is never enough, which is the whole point of
the second factor.
"""

import hmac
import time
from urllib.parse import parse_qs, quote

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_, update
from sqlmodel import Session

from app import mail
from app.auth import challenges, core, identities, oauth, ratelimit, signup, throttle, totp
from app.auth.guard import SAFE_METHODS, client_ip, enforce_origin
from app.config import settings
from app.db import get_session
from app.models.auth import AppUser, PendingSignup, utcnow

router = APIRouter(prefix="/api/auth", tags=["auth"])

# 30 days, matching AuthSession.default_expiry.
_COOKIE_MAX_AGE = 30 * 24 * 3600

# The access code may be four characters; an email password may not. They are
# different things protecting the same account from different places — the code
# is typed on a phone by someone who already has the URL, the password is the
# credential an attacker guesses from anywhere.
MIN_EMAIL_PASSWORD_LEN = 8


class PasscodePayload(BaseModel):
    passcode: str = Field(min_length=1, max_length=256)


class EmailPayload(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)


class VerifyPayload(BaseModel):
    challenge_id: int
    code: str = Field(min_length=1, max_length=32)


class ResendPayload(BaseModel):
    challenge_id: int


class CodePayload(BaseModel):
    code: str = Field(min_length=1, max_length=64)


def _issue_cookies(response: Response, token: str, csrf: str) -> None:
    """Session cookie is HttpOnly so script can't read it; the CSRF cookie is
    readable on purpose — the UI echoes it back in a header, which a
    cross-origin page cannot do.

    `secure` follows `public_mode` rather than being hardcoded either way: on
    the server it must be set, and on localhost setting it would mean the
    browser silently discards both cookies and login appears to do nothing.

    `samesite="lax"` is correct in both. The OAuth provider returns the user by
    a top-level GET navigation, which Lax permits and Strict would drop —
    landing the user back on a login screen after a successful sign-in.
    """
    secure = settings.cookies_secure
    response.set_cookie(
        core.SESSION_COOKIE,
        token,
        max_age=_COOKIE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
    response.set_cookie(
        core.CSRF_COOKIE,
        csrf,
        max_age=_COOKIE_MAX_AGE,
        httponly=False,
        samesite="lax",
        secure=secure,
        path="/",
    )


def _clear_cookies(response: Response) -> None:
    response.delete_cookie(core.SESSION_COOKIE, path="/")
    response.delete_cookie(core.CSRF_COOKIE, path="/")


def _current_user(request: Request, session: Session) -> AppUser | None:
    """The signed-in account, or None. Never raises — callers branch on it."""
    auth = core.resolve_session(session, request.cookies.get(core.SESSION_COOKIE))
    if auth is None:
        return None
    return session.get(AppUser, auth.user_id)


def _require_session(request: Request, session: Session) -> AppUser:
    """The signed-in account, plus the CSRF check `require_auth` performs.

    This router cannot take `require_auth` as a dependency: it also carries the
    routes used *before* there is a session, and demanding one there would lock
    everybody out of their own login screen. So the third layer is applied here
    by hand — and it has to be applied, because these are the routes that
    change the way into the account. `/passcode` rewrites the access code,
    `/totp/disable` switches off the second factor, `DELETE /identities/{id}`
    removes a way in. Those are precisely what a CSRF token exists to stop
    another page from doing on the user's behalf.

    `SameSite=lax` and the Origin allowlist already cover a browser attacker.
    This is the layer that does not assume the caller is a browser obeying
    either of them.

    `logout` deliberately stays outside this: the worst a forged logout does is
    annoy, while a stale CSRF cookie that blocked one would leave a user unable
    to sign out of their own account.
    """
    auth = core.resolve_session(session, request.cookies.get(core.SESSION_COOKIE))
    if auth is None:
        raise HTTPException(status_code=401, detail="Nepřihlášeno.")

    if request.method not in SAFE_METHODS:
        sent = request.headers.get(core.CSRF_HEADER, "")
        if not hmac.compare_digest(sent, auth.csrf_token):
            raise HTTPException(status_code=403, detail="Chybí nebo nesedí CSRF token.")

    user = session.get(AppUser, auth.user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Nepřihlášeno.")
    return user


def _sign_in(session: Session, response: Response, user: AppUser, ip: str) -> dict:
    throttle.clear_failures(session, ip)
    token, csrf = core.create_session(session, user.id)
    _issue_cookies(response, token, csrf)
    return {"authenticated": True}


def _revoke_other_devices(request: Request, session: Session, user_id: int) -> None:
    """Every credential change invalidates the sessions that predate it.

    `core.revoke_others` keeps the caller's own session, so this is safe to
    call from inside the screen that made the change.
    """
    core.revoke_others(session, user_id, request.cookies.get(core.SESSION_COOKIE))


def _guard_throttle(session: Session, ip: str) -> None:
    locked = throttle.lockout_remaining(session, ip)
    if locked:
        raise HTTPException(
            status_code=429, detail=f"Příliš mnoho pokusů. Zkus to za {locked} s."
        )


def _fail(session: Session, ip: str, detail: str, status: int = 401) -> HTTPException:
    throttle.record_failure(session, ip)
    return HTTPException(status_code=status, detail=detail)


# --------------------------------------------------------------------- state


@router.get("/state")
def auth_state(request: Request, session: Session = Depends(get_session)):
    """What the login screen needs to render itself."""
    enforce_origin(request)
    user = core.get_user(session)
    signed_in = _current_user(request, session)
    linked = identities.identities_for(session, signed_in.id) if signed_in else []

    return {
        "has_account": user is not None,
        "authenticated": signed_in is not None,
        "user": (
            {
                "display_name": signed_in.display_name,
                "email": signed_in.email,
                "provider": signed_in.provider,
                "email_verified": bool(signed_in.email_verified),
                "totp_confirmed": bool(signed_in.totp_confirmed),
                "recovery_codes_left": challenges.recovery_remaining(session, signed_in.id),
            }
            if signed_in is not None
            else None
        ),
        "identities": [
            {
                "id": i.id,
                "provider": i.provider,
                "email": i.email,
                "display_name": i.display_name,
                "created_at": i.created_at,
            }
            for i in linked
        ],
        "oauth": oauth.available(),
        "passcode_enabled": settings.passcode_login_enabled,
        # An unset mail key locally means codes print to the terminal, which is
        # a working development setup; on a server it means email sign-in
        # genuinely cannot work, so the UI must not offer it.
        "email_enabled": mail.is_configured() or not settings.public_mode,
        "min_passcode_length": core.MIN_PASSCODE_LEN,
        "min_password_length": MIN_EMAIL_PASSWORD_LEN,
        "locked_for_seconds": throttle.lockout_remaining(session, client_ip(request)),
    }


# --------------------------------------------------------------- access code


@router.post("/setup")
def setup(
    payload: PasscodePayload,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    """First run only — creates the account with an access code.

    Refused when `OWNER_EMAIL` is set, which is the configuration a public
    deployment uses: there, the account has to be claimed by an identity that
    proves who it is, and the access code is added afterwards from inside
    (`POST /passcode`). Otherwise the first stranger to open the URL could
    claim the app with four digits of their choosing.
    """
    enforce_origin(request)
    if core.has_account(session):
        raise HTTPException(status_code=409, detail="Účet už existuje.")
    if not settings.passcode_login_enabled:
        raise HTTPException(status_code=403, detail="Přihlášení kódem je vypnuté.")
    if settings.owner_email:
        raise HTTPException(
            status_code=403,
            detail="Účet musí nejdřív převzít vlastník — přihlas se Googlem, GitHubem nebo e-mailem.",
        )

    passcode = payload.passcode.strip()
    if len(passcode) < core.MIN_PASSCODE_LEN:
        raise HTTPException(
            status_code=422,
            detail=f"Heslo musí mít aspoň {core.MIN_PASSCODE_LEN} znaků.",
        )

    user = identities.resolve(
        session,
        provider=identities.LOCAL_PROVIDER,
        subject=identities.LOCAL_PROVIDER,
        display_name="Já",
        secret_hash=core.hash_passcode(passcode),
    )
    return _sign_in(session, response, user, client_ip(request))


@router.post("/login")
def login(
    payload: PasscodePayload,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    ip = client_ip(request)
    if not settings.passcode_login_enabled:
        raise HTTPException(status_code=403, detail="Přihlášení kódem je vypnuté.")
    _guard_throttle(session, ip)

    user = core.get_user(session)
    # Hash even when there's no account, so a missing account and a wrong
    # passcode take the same time and can't be told apart.
    stored = identities.local_secret(session)
    if not core.verify_passcode(payload.passcode, stored) or user is None:
        raise _fail(session, ip, "Nesprávné heslo.")

    return _sign_in(session, response, user, ip)


@router.post("/passcode")
def set_passcode(
    payload: PasscodePayload,
    request: Request,
    session: Session = Depends(get_session),
):
    """Set or change the access code. Requires being signed in already.

    This is the other half of the `/setup` refusal above: on a server the
    account is claimed with a real identity, and the four-digit code is added
    here, from inside, by someone who is already in.
    """
    enforce_origin(request)
    user = _require_session(request, session)

    passcode = payload.passcode.strip()
    if len(passcode) < core.MIN_PASSCODE_LEN:
        raise HTTPException(
            status_code=422,
            detail=f"Kód musí mít aspoň {core.MIN_PASSCODE_LEN} znaků.",
        )
    identities.set_secret(
        session,
        user.id,
        identities.LOCAL_PROVIDER,
        identities.LOCAL_PROVIDER,
        core.hash_passcode(passcode),
    )
    _revoke_other_devices(request, session, user.id)
    return {"ok": True}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    core.revoke_session(session, request.cookies.get(core.SESSION_COOKIE))
    _clear_cookies(response)
    return {"authenticated": False}


# --------------------------------------------------------------------- email


def _mail_body(code: str, purpose: str) -> tuple[str, str]:
    what = "Potvrzení e-mailu" if purpose == challenges.PURPOSE_VERIFY else "Přihlášení"
    minutes = int(challenges.TTL.total_seconds() // 60)
    return (
        f"Refrakt — {what.lower()}: {code}",
        f"{what} do Refraktu.\n\nTvůj kód: {code}\n\n"
        f"Platí {minutes} minut a jde použít jednou. "
        "Pokud ses nepřihlašoval ty, nic nedělej — bez kódu se nikdo nedostane dovnitř.",
    )


# address -> monotonic timestamp of the last code mailed to it. Resend's free
# tier is 100 messages a day, and `/email/register` is reachable without a
# session — without this, one script empties the day's quota in a minute and
# nobody (including Tomáš) can receive a login code until tomorrow.
_MAIL_COOLDOWN_SECONDS = 60.0
_last_mailed: dict[str, float] = {}


def _mail_cooldown_left(email: str) -> int:
    now = time.monotonic()
    for addr, sent in [(a, t) for a, t in _last_mailed.items()
                       if now - t > _MAIL_COOLDOWN_SECONDS]:
        del _last_mailed[addr]
    sent = _last_mailed.get(email)
    if sent is None:
        return 0
    return max(0, int(_MAIL_COOLDOWN_SECONDS - (now - sent)) + 1)


def _check_mail_cooldown(email: str) -> None:
    waiting = _mail_cooldown_left(email)
    if waiting:
        raise HTTPException(
            status_code=429, detail=f"Kód už byl odeslán. Zkus to za {waiting} s."
        )


async def _deliver(session: Session, row, code: str, email: str, purpose: str) -> None:
    """Mail `code`, or drop `row` if the provider refuses.

    A row whose code went nowhere is unusable. Leaving it would mean the next
    "poslat znovu" rotates a row the user never received a code for, which
    reads as the resend not working. Shared by mailed challenges and pending
    signups so the failure path is identical for both.
    """
    subject, body = _mail_body(code, purpose)
    if not await mail.send(email, subject, body):
        session.delete(row)
        session.commit()
        raise HTTPException(status_code=503, detail="Nepodařilo se odeslat kód na e-mail.")
    _last_mailed[email] = time.monotonic()


async def _send_challenge(session: Session, user: AppUser, email: str, purpose: str) -> dict:
    _check_mail_cooldown(email)
    challenge, code = challenges.create(session, user.id, email, purpose)
    await _deliver(session, challenge, code, email, purpose)
    return {
        "stage": "2fa",
        "challenge_id": challenge.id,
        "method": "email",
        "email": _mask(email),
    }


async def _send_pending(session: Session, email: str, password_hash: str) -> dict:
    # The cooldown is checked before the row is written: a 429 must not replace
    # the pending signup whose code the user may still be typing in.
    _check_mail_cooldown(email)
    pending, code = signup.create(session, email, password_hash)
    await _deliver(session, pending, code, email, challenges.PURPOSE_VERIFY)
    return {
        "stage": "2fa",
        "challenge_id": signup.challenge_id(pending),
        "method": "email",
        "email": _mask(email),
    }


def _mask(email: str) -> str:
    """`tomas.radek111@gmail.com` -> `to…11@gmail.com`.

    The screen says which address the code went to without printing the whole
    thing — the login screen is shown to whoever has the URL, and a full
    address there is a free gift to anyone phishing it later.
    """
    name, _, domain = email.partition("@")
    if len(name) <= 4:
        return f"{name[:1]}…@{domain}"
    return f"{name[:2]}…{name[-2:]}@{domain}"


@router.post("/email/register")
async def email_register(
    payload: EmailPayload,
    request: Request,
    session: Session = Depends(get_session),
):
    """Start an e-mail signup, or link an address to a signed-in account.

    An address with no identity and no signed-in user writes a pending signup
    and nothing else — see `app.auth.signup`. The account itself is created by
    `/email/verify`, once the mailed code proves the address.
    """
    enforce_origin(request)
    ip = client_ip(request)
    _guard_throttle(session, ip)

    if not identities.valid_email(payload.email):
        raise HTTPException(status_code=422, detail="Tohle nevypadá jako e-mailová adresa.")
    email = identities.normalize_email(payload.email)
    if len(payload.password) < MIN_EMAIL_PASSWORD_LEN:
        raise HTTPException(
            status_code=422,
            detail=f"Heslo musí mít aspoň {MIN_EMAIL_PASSWORD_LEN} znaků.",
        )

    # Registering an address that already has an identity is a sign-in wearing a
    # different hat. `identities.resolve` deliberately never re-checks
    # `secret_hash` on an existing identity — a sign-in must not be able to
    # rewrite the credential it was checked against — so without this, anyone
    # could type the owner's address with any password and have a live login
    # code mailed to it.
    current_user = _current_user(request, session)
    existing = identities.find_identity(session, identities.EMAIL_PROVIDER, email)
    if existing is not None and not core.verify_passcode(
        payload.password, existing.secret_hash
    ):
        raise _fail(session, ip, "Nesprávný e-mail nebo heslo.")

    if existing is None and current_user is None:
        # A brand-new address with nobody signed in: the address has not been
        # proven, so nothing account-shaped may be written yet. Creating the
        # account here is what let the first stranger to type `OWNER_EMAIL`
        # claim the deployment and lock the owner out with `jiny_ucet`.
        # `check_can_join` answers the owner and single-account rules without
        # writing, so a refused address still fails at registration instead of
        # getting a code mailed to it.
        try:
            identities.check_can_join(session, email=email, current_user=None)
        except identities.NotTheOwner as exc:
            raise _fail(session, ip, str(exc), status=403) from exc
        except identities.DifferentAccount as exc:
            raise _fail(session, ip, "jiny_ucet", status=403) from exc

        return await _send_pending(session, email, core.hash_passcode(payload.password))

    try:
        user = identities.resolve(
            session,
            provider=identities.EMAIL_PROVIDER,
            subject=email,
            email=email,
            display_name=email,
            current_user=current_user,
            secret_hash=core.hash_passcode(payload.password),
        )
    except identities.NotTheOwner as exc:
        raise _fail(session, ip, str(exc), status=403) from exc
    except identities.DifferentAccount as exc:
        raise _fail(session, ip, "jiny_ucet", status=403) from exc

    return await _send_challenge(session, user, email, challenges.PURPOSE_VERIFY)


@router.post("/email/login")
async def email_login(
    payload: EmailPayload,
    request: Request,
    session: Session = Depends(get_session),
):
    """Password check only. A session is issued by `/email/verify`, never here."""
    enforce_origin(request)
    ip = client_ip(request)
    _guard_throttle(session, ip)

    email = identities.normalize_email(payload.email)
    identity = identities.find_identity(session, identities.EMAIL_PROVIDER, email or "")
    stored = identity.secret_hash if identity else None
    # Hashed even when the identity does not exist, so "no such address" and
    # "wrong password" cost the same and cannot be told apart by timing.
    if not core.verify_passcode(payload.password, stored) or identity is None:
        raise _fail(session, ip, "Nesprávný e-mail nebo heslo.")

    user = session.get(AppUser, identity.user_id)
    if user is None:
        raise _fail(session, ip, "Nesprávný e-mail nebo heslo.")

    # An authenticator app, once confirmed, replaces the emailed code: it is
    # faster, works with no inbox and no mail provider, and does not spend the
    # 100-messages-a-day free quota on routine sign-ins.
    #
    # A challenge row is still created, with nothing mailed. It is the token
    # that says "the password was checked" — without it `/totp/verify` would be
    # a password-free way in, guarded by six digits alone.
    if user.totp_confirmed and user.totp_secret:
        challenge, _unused = challenges.create(
            session, user.id, email or "", challenges.PURPOSE_TOTP
        )
        return {
            "stage": "2fa",
            "challenge_id": challenge.id,
            "method": "totp",
            "email": _mask(email or ""),
        }

    return await _send_challenge(session, user, email or "", challenges.PURPOSE_LOGIN)


@router.post("/email/verify")
def email_verify(
    payload: VerifyPayload,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    """The second factor. The only email route that issues cookies."""
    enforce_origin(request)
    ip = client_ip(request)
    _guard_throttle(session, ip)

    if payload.challenge_id < 0:
        return _verify_pending_signup(payload, request, response, session, ip)

    try:
        pending = challenges.load(session, payload.challenge_id)
        if pending.purpose not in challenges.MAILED_PURPOSES:
            raise challenges.ChallengeError("Tenhle krok se ověřuje aplikací, ne e-mailem.")
        challenge = challenges.verify(session, payload.challenge_id, payload.code)
    except challenges.ChallengeError as exc:
        raise _fail(session, ip, str(exc)) from exc

    user = session.get(AppUser, challenge.user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Účet už neexistuje.")

    if challenge.purpose == challenges.PURPOSE_VERIFY:
        user.email_verified = True
        if not user.email:
            user.email = challenge.email
        session.add(user)
        session.commit()

    return _sign_in(session, response, user, ip)


def _verify_pending_signup(
    payload: VerifyPayload,
    request: Request,
    response: Response,
    session: Session,
    ip: str,
):
    """Turn a proven pending signup into the account, then sign in.

    This is the first point at which anything account-shaped is written. The
    code was checked against the row that was created at registration, and only
    now do the owner rules run — so an unverified registration for
    `OWNER_EMAIL` cannot claim the account or block the real owner.
    """
    try:
        pending = signup.load(session, -payload.challenge_id)
        challenges.verify_row(session, pending, payload.code)
    except challenges.ChallengeError as exc:
        raise _fail(session, ip, str(exc)) from exc

    # A pending row must never become a sign-in to an account that appeared
    # while it waited. That happens when two rows for the same address were
    # written (a re-register racing the first one) and the other verified
    # first; this row lost, and `resolve()` would otherwise return that
    # account without checking this row's password at all.
    if identities.find_identity(session, identities.EMAIL_PROVIDER, pending.email) is not None:
        session.delete(pending)
        session.commit()
        raise _fail(session, ip, "jiny_ucet", status=403)

    try:
        user = identities.resolve(
            session,
            provider=identities.EMAIL_PROVIDER,
            subject=pending.email,
            email=pending.email,
            display_name=pending.email,
            current_user=_current_user(request, session),
            secret_hash=pending.password_hash,
        )
    except identities.NotTheOwner as exc:
        session.delete(pending)
        session.commit()
        raise _fail(session, ip, str(exc), status=403) from exc
    except identities.DifferentAccount as exc:
        session.delete(pending)
        session.commit()
        raise _fail(session, ip, "jiny_ucet", status=403) from exc

    user.email_verified = True
    if not user.email:
        user.email = pending.email
    session.add(user)
    session.delete(pending)
    session.commit()

    return _sign_in(session, response, user, ip)


def _claim_totp_step(session: Session, user: AppUser, step: int) -> bool:
    """Record `step` as the user's last accepted TOTP step, unless it is not newer.

    One conditional UPDATE, so two requests racing with the same code cannot
    both read the old step and both get in: the database lets one through.
    """
    claimed = session.execute(
        update(AppUser)
        .where(AppUser.id == user.id)
        .where(or_(AppUser.totp_last_step.is_(None), AppUser.totp_last_step < step))
        .values(totp_last_step=step)
    ).rowcount
    session.commit()
    session.refresh(user)
    return claimed == 1


@router.post("/totp/verify")
def totp_verify(
    payload: VerifyPayload,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
):
    """Finish an email login whose second factor is an authenticator app.

    `challenge_id` is the row `/email/login` created after checking the
    password, which is what keeps this from being a way in that needs no
    password. Also accepts a recovery code, because "my phone is gone" is
    exactly when a user reaches this screen and cannot produce a TOTP code.
    """
    enforce_origin(request)
    ip = client_ip(request)
    _guard_throttle(session, ip)

    try:
        challenge = challenges.load(session, payload.challenge_id)
        if challenge.purpose != challenges.PURPOSE_TOTP:
            raise challenges.ChallengeError("Tenhle krok se ověřuje e-mailem, ne aplikací.")
        challenges.check_usable(session, challenge)
    except challenges.ChallengeError as exc:
        raise _fail(session, ip, str(exc)) from exc

    user = session.get(AppUser, challenge.user_id)
    if user is None or not user.totp_confirmed or not user.totp_secret:
        raise _fail(session, ip, "Dvoufázové ověření není nastavené.")

    code = payload.code.strip()
    step = totp.matched_step(user.totp_secret, code)
    if step is not None and not _claim_totp_step(session, user, step):
        # A code is only good once. One whose step was already accepted is a
        # replay and is refused exactly like a wrong code: same status, same
        # message, same failure counting.
        step = None

    if step is None and not challenges.redeem_recovery(session, user.id, code):
        # Counted on the challenge as well as the IP, so five wrong codes burn
        # this login attempt and force the password step to be repeated.
        challenge.attempts += 1
        if challenge.attempts >= challenges.MAX_ATTEMPTS:
            session.delete(challenge)
        else:
            session.add(challenge)
        session.commit()
        raise _fail(session, ip, "Nesprávný kód.")

    challenges.consume(session, challenge)
    return _sign_in(session, response, user, ip)


@router.post("/email/resend")
async def email_resend(
    payload: ResendPayload,
    request: Request,
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    ip = client_ip(request)
    _guard_throttle(session, ip)

    try:
        if payload.challenge_id < 0:
            row = signup.load(session, -payload.challenge_id)
            # Several live pending rows can exist for one address, so a per-row
            # cooldown would let a stranger multiply the mail sent to it. The
            # per-address cooldown caps that, and a row whose address already
            # has an account can never become one, so it gets no more mail.
            if identities.find_identity(session, identities.EMAIL_PROVIDER, row.email):
                session.delete(row)
                session.commit()
                raise HTTPException(status_code=410, detail="Tahle adresa už účet má.")
            purpose = challenges.PURPOSE_VERIFY
            expired = "Kód vypršel. Začni registraci znovu."
        else:
            row = challenges.load(session, payload.challenge_id)
            if row.purpose not in challenges.MAILED_PURPOSES:
                raise HTTPException(status_code=409, detail="Tenhle krok se e-mailem neověřuje.")
            purpose = row.purpose
            expired = "Kód vypršel. Začni přihlášení znovu."
    except challenges.ChallengeError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if row.consumed_at is not None:
        raise HTTPException(status_code=409, detail="Tenhle kód už byl použitý.")
    if challenges._aware(row.expires_at) <= utcnow():
        raise HTTPException(status_code=410, detail=expired)
    if isinstance(row, PendingSignup):
        _check_mail_cooldown(row.email)

    wait = challenges.may_resend(row)
    if wait:
        raise HTTPException(status_code=429, detail=f"Počkej ještě {wait} s.")

    code = challenges.rotate_code(session, row)
    subject, body = _mail_body(code, purpose)
    if not await mail.send(row.email, subject, body):
        raise HTTPException(status_code=503, detail="Nepodařilo se odeslat kód na e-mail.")
    _last_mailed[row.email] = time.monotonic()
    return {"sent": True, "email": _mask(row.email)}


# ---------------------------------------------------------------------- TOTP


@router.post("/totp/setup")
def totp_setup(request: Request, session: Session = Depends(get_session)):
    """Mint a secret. Not active until `/totp/confirm` proves the app agrees."""
    enforce_origin(request)
    user = _require_session(request, session)

    secret = totp.secret()
    user.totp_secret = secret
    user.totp_confirmed = False
    session.add(user)
    session.commit()
    account = user.email or "Refrakt"
    return {"secret": secret, "uri": totp.uri(secret, account), "digits": totp.DIGITS}


@router.post("/totp/confirm")
def totp_confirm(
    payload: CodePayload,
    request: Request,
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    user = _require_session(request, session)
    if not user.totp_secret:
        raise HTTPException(status_code=409, detail="Nejdřív si nech vygenerovat klíč.")
    step = totp.matched_step(user.totp_secret, payload.code)
    if step is None:
        raise HTTPException(status_code=401, detail="Kód nesedí. Zkontroluj čas na telefonu.")

    # The watermark starts at enrolment, not at the first login: without it the
    # code that proved the app was configured could still be typed back at
    # `/totp/verify` to sign in.
    user.totp_confirmed = True
    user.totp_last_step = step
    session.add(user)
    session.commit()
    # Issued here and shown exactly once: they are the only way back in if the
    # phone is lost, and storing them anywhere retrievable would defeat them.
    return {"confirmed": True, "recovery_codes": challenges.issue_recovery(session, user.id)}


@router.post("/totp/disable")
def totp_disable(request: Request, session: Session = Depends(get_session)):
    enforce_origin(request)
    user = _require_session(request, session)
    user.totp_secret = None
    user.totp_confirmed = False
    session.add(user)
    session.commit()
    challenges.clear_recovery(session, user.id)
    _revoke_other_devices(request, session, user.id)
    return {"confirmed": False}


# ---------------------------------------------------------------- identities


@router.delete("/identities/{identity_id}")
def unlink_identity(
    identity_id: int,
    request: Request,
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    user = _require_session(request, session)
    try:
        identities.unlink(session, user.id, identity_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _revoke_other_devices(request, session, user.id)
    return {"ok": True}


# --------------------------------------------------------------------- OAuth


@router.get("/oauth/{provider_id}/start")
def oauth_start(provider_id: str, request: Request, session: Session = Depends(get_session)):
    enforce_origin(request)
    # Unauthenticated and it costs a slot in the pending-handshake table, so it
    # gets a ceiling of its own.
    try:
        ratelimit.check("oauth-start", client_ip(request), limit=10, window=60.0)
    except ratelimit.RateLimited as exc:
        raise HTTPException(
            status_code=429,
            detail=f"Příliš mnoho pokusů. Zkus to za {exc.retry_after} s.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc

    current_user = _current_user(request, session)
    try:
        url, state = oauth.begin(
            provider_id, link_user_id=current_user.id if current_user else None
        )
    except oauth.OAuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    response = RedirectResponse(url, status_code=307)
    # Proof that the callback lands in the same browser that started the flow.
    # HttpOnly so no script can read it, Lax so it survives the provider's
    # top-level GET back, and short-lived because a handshake is short-lived.
    response.set_cookie(
        oauth.STATE_COOKIE,
        state,
        max_age=int(oauth.STATE_TTL_SECONDS),
        httponly=True,
        samesite="lax",
        secure=settings.cookies_secure,
        path="/api/auth/oauth",
    )
    return response


def _finish_oauth(
    session: Session, provider_id: str, claims: dict, current_user: AppUser | None
) -> RedirectResponse:
    """Sign in, create or link — `identities.resolve` decides which."""
    try:
        user = identities.resolve(
            session,
            provider=provider_id,
            subject=claims["sub"],
            email=claims.get("email"),
            display_name=claims.get("name"),
            current_user=current_user,
        )
    except identities.DifferentAccount:
        return _oauth_failed("jiny_ucet")
    except identities.NotTheOwner:
        return _oauth_failed("neni_vlastnik")

    token, csrf = core.create_session(session, user.id)
    response = RedirectResponse(settings.frontend_url, status_code=303)
    _issue_cookies(response, token, csrf)
    return response


def _oauth_failed(message: str) -> RedirectResponse:
    """Back to the login screen with a readable reason.

    `quote` matters: the messages are Czech sentences with spaces and
    punctuation, which would otherwise truncate at the first character the
    browser treats as a URL delimiter.
    """
    response = RedirectResponse(
        f"{settings.frontend_url}/?auth_error={quote(message, safe='')}", status_code=303
    )
    response.delete_cookie(oauth.STATE_COOKIE, path="/api/auth/oauth")
    return response


@router.get("/oauth/{provider_id}/callback")
async def oauth_callback(
    provider_id: str,
    request: Request,
    state: str = "",
    code: str = "",
    session: Session = Depends(get_session),
):
    enforce_origin(request)
    current_user = _current_user(request, session)

    # The cookie is the actual CSRF defence here — see `oauth.STATE_COOKIE`.
    # Without it a forged callback would silently link an attacker's provider
    # account to whoever is signed in, handing over every stored API key.
    cookie_state = request.cookies.get(oauth.STATE_COOKIE, "")
    if not state or not cookie_state or not hmac.compare_digest(state, cookie_state):
        return _oauth_failed("Přihlášení neproběhlo v tomto prohlížeči. Zkuste to znovu.")

    try:
        expected_provider, verifier, link_user_id = oauth.take_pending(state)
        if expected_provider != provider_id:
            raise oauth.OAuthError("Provider neodpovídá zahájenému přihlášení.")
        # A flow started signed out must not finish as a link onto an account,
        # and one started by user A must not finish on user B.
        if link_user_id != (current_user.id if current_user else None):
            raise oauth.OAuthError("Přihlášení se změnilo během přesměrování.")
        claims = await oauth.exchange(provider_id, code, verifier)
    except oauth.OAuthError as exc:
        return _oauth_failed(str(exc))

    response = _finish_oauth(session, provider_id, claims, current_user)
    response.delete_cookie(oauth.STATE_COOKIE, path="/api/auth/oauth")
    return response


@router.post("/oauth/{provider_id}/callback")
async def oauth_callback_post(
    provider_id: str,
    request: Request,
    session: Session = Depends(get_session),
):
    """Apple replies with `response_mode=form_post`, so it lands here.

    The body is parsed by hand rather than with `Form(...)`: FastAPI's form
    support pulls in python-multipart, and Apple posts plain
    `application/x-www-form-urlencoded` — one stdlib call covers it.
    """
    raw = (await request.body()).decode("utf-8", errors="replace")
    fields = parse_qs(raw, keep_blank_values=True)
    state = fields.get("state", [""])[0]
    code = fields.get("code", [""])[0]
    return await oauth_callback(provider_id, request, state, code, session)
