"""OpenID Connect sign-in for dashboard users (Auth0 or any compatible provider).

The browser is redirected to the provider's hosted login page, so CloudGuard
never sees a password and loads no third-party script. On the way back, the
callback exchanges the one-time code (authorization code + PKCE, tied to the
browser by a ``state`` value), verifies the returned ID token, keeps it in a
server-side session and sets an HttpOnly cookie holding only an opaque session
id. Every later request re-verifies the stored token before a principal is
granted (see ``app.auth.resolve_session``).

Configuration lives in ``CLOUDGUARD_OIDC_ISSUER``, ``CLOUDGUARD_OIDC_CLIENT_ID``
and ``CLOUDGUARD_OIDC_CLIENT_SECRET``; with all three unset the routes below
answer 404 and the dashboard only offers API-key sign-in.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse

from app.auth import SESSION_COOKIE_NAME, create_session, resolve_session, sessions
from app.config import (
    get_oidc_prompt,
    get_oidc_settings,
    get_public_base_url,
    get_session_hours,
    is_loopback_host,
    is_trusted_http_url,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", include_in_schema=False)

STATE_COOKIE_NAME = "cg_oidc"
STATE_COOKIE_SECONDS = 600
DISCOVERY_CACHE_SECONDS = 3600.0
OIDC_SCOPES = "openid profile email"
_DISCOVERY_KEYS = ("authorization_endpoint", "token_endpoint", "jwks_uri")

# issuer -> (expires at, metadata)
_discovery: dict[str, tuple[float, dict[str, str]]] = {}


class OidcUnavailable(Exception):
    """The identity provider could not be reached, or answered unusably."""


async def discover(issuer: str) -> dict[str, str]:
    """Fetch (and cache) the provider's OpenID Connect discovery document."""
    now = time.monotonic()
    cached = _discovery.get(issuer)
    if cached and cached[0] > now:
        return cached[1]
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            response = await client.get(
                f"{issuer}.well-known/openid-configuration",
                headers={"Accept": "application/json"},
            )
        response.raise_for_status()
        document = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise OidcUnavailable(f"discovery failed ({type(exc).__name__})") from exc
    if not isinstance(document, dict):
        raise OidcUnavailable("discovery document is not a JSON object")
    metadata = {name: str(document.get(name) or "") for name in _DISCOVERY_KEYS}
    if not all(metadata.values()):
        raise OidcUnavailable("discovery document is missing an endpoint")
    if not all(is_trusted_http_url(url) for url in metadata.values()):
        raise OidcUnavailable("discovery document lists an untrusted URL")
    _discovery[issuer] = (now + DISCOVERY_CACHE_SECONDS, metadata)
    return metadata


async def exchange_code(
    token_endpoint: str,
    *,
    code: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str,
    code_verifier: str,
) -> dict[str, Any]:
    """Swap the one-time authorization code for the provider's tokens."""
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            response = await client.post(
                token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code_verifier": code_verifier,
                },
                headers={"Accept": "application/json"},
            )
    except httpx.HTTPError as exc:
        raise OidcUnavailable(f"token exchange failed ({type(exc).__name__})") from exc
    if response.status_code != 200:
        raise OidcUnavailable(f"token endpoint answered {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise OidcUnavailable("token endpoint returned no JSON") from exc
    if not isinstance(payload, dict):
        raise OidcUnavailable("token endpoint returned an unexpected body")
    return payload


def base_url_for(request: Request) -> str:
    """Return this deployment's public address, without a trailing slash.

    ``CLOUDGUARD_BASE_URL`` wins. Without it the request's own address is used,
    and only when it is loopback: otherwise a forged Host header could send the
    sign-in round-trip somewhere else.
    """
    configured = get_public_base_url()
    if configured:
        return configured
    if is_loopback_host(request.url.hostname):
        return str(request.base_url).rstrip("/")
    raise HTTPException(
        status_code=500,
        detail=(
            "CLOUDGUARD_BASE_URL is not set. It is required for user sign-in "
            "on anything other than a local development machine."
        ),
    )


def _pkce_pair() -> tuple[str, str]:
    """Return a fresh PKCE (verifier, S256 challenge) pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _cookie_flags(request: Request) -> dict[str, Any]:
    """Cookie attributes for this deployment: HttpOnly always, Secure behind https."""
    return {
        "httponly": True,
        "secure": base_url_for(request).startswith("https://"),
        "samesite": "lax",
    }


def _failed(code: str) -> RedirectResponse:
    """Send the browser back to the sign-in page with a short reason code."""
    return RedirectResponse(f"/dashboard?auth_error={code}", status_code=302)


def _not_configured() -> HTTPException:
    return HTTPException(
        status_code=404, detail="User sign-in is not configured on this deployment."
    )


@router.get("/status")
async def sign_in_status() -> JSONResponse:
    """Tell the dashboard whether this deployment offers user sign-in."""
    return JSONResponse(
        {"oidc": bool(get_oidc_settings())}, headers={"Cache-Control": "no-store"}
    )


@router.get("/login")
async def login(request: Request) -> RedirectResponse:
    """Start sign-in: redirect the browser to the provider's login page."""
    settings = get_oidc_settings()
    if not settings:
        raise _not_configured()
    base = base_url_for(request)
    try:
        metadata = await discover(settings["issuer"])
    except OidcUnavailable as exc:
        logger.error("User sign-in is unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="The login provider could not be reached. Try again shortly.",
        ) from exc

    state = secrets.token_urlsafe(24)
    verifier, challenge = _pkce_pair()
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": settings["client_id"],
        "redirect_uri": f"{base}/auth/callback",
        "scope": OIDC_SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    prompt = get_oidc_prompt()
    if prompt:
        params["prompt"] = prompt
    # Auth0's Universal Login shows its sign-up screen when asked; other
    # providers ignore the parameter (RFC 6749 requires ignoring unknown ones).
    if (request.query_params.get("intent") or "").strip().lower() in ("register", "signup"):
        params["screen_hint"] = "signup"
    response = RedirectResponse(
        f"{metadata['authorization_endpoint']}?{urlencode(params)}", status_code=302
    )
    # The state and the PKCE verifier ride in one short-lived HttpOnly cookie,
    # so only the browser that started sign-in can finish it.
    response.set_cookie(
        STATE_COOKIE_NAME,
        f"{state}.{verifier}",
        max_age=STATE_COOKIE_SECONDS,
        path="/auth",
        **_cookie_flags(request),
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/callback")
async def callback(request: Request) -> RedirectResponse:
    """Finish sign-in: check ``state``, exchange the code, open a session."""
    settings = get_oidc_settings()
    if not settings:
        raise _not_configured()
    params = request.query_params
    if params.get("error"):
        logger.warning("Login provider refused sign-in: %s", params.get("error"))
        return _failed("provider")

    code = (params.get("code") or "").strip()
    state = (params.get("state") or "").strip()
    expected_state, _, verifier = (request.cookies.get(STATE_COOKIE_NAME) or "").partition(".")
    if not code or not verifier or not state or not hmac.compare_digest(state, expected_state):
        logger.warning("Refused a sign-in callback with a missing or mismatched state")
        return _failed("state")

    base = base_url_for(request)
    redirect_uri = f"{base}/auth/callback"
    try:
        metadata = await discover(settings["issuer"])
        tokens = await exchange_code(
            metadata["token_endpoint"],
            code=code,
            redirect_uri=redirect_uri,
            client_id=settings["client_id"],
            client_secret=settings["client_secret"],
            code_verifier=verifier,
        )
    except OidcUnavailable as exc:
        logger.error("User sign-in failed: %s", exc)
        return _failed("provider")

    id_token = tokens.get("id_token")
    ttl_seconds = get_session_hours() * 3600.0
    session_id = await run_in_threadpool(
        create_session,
        id_token if isinstance(id_token, str) else None,
        jwks_url=metadata["jwks_uri"],
        issuer=settings["issuer"],
        audience=settings["client_id"],
        ttl_seconds=ttl_seconds,
    )
    if session_id is None:
        return _failed("token")

    response = RedirectResponse("/dashboard", status_code=302)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        session_id,
        max_age=int(ttl_seconds),
        path="/",
        **_cookie_flags(request),
    )
    response.delete_cookie(STATE_COOKIE_NAME, path="/auth")
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/session")
async def current_session(request: Request) -> JSONResponse:
    """Describe the signed-in user, or answer 401 when there is no live session."""
    principal = await run_in_threadpool(
        resolve_session, request.cookies.get(SESSION_COOKIE_NAME)
    )
    if principal is None:
        return JSONResponse(
            {"detail": "No signed-in session."}, status_code=401, headers={"Cache-Control": "no-store"}
        )
    return JSONResponse(
        {
            "key_id": principal.key_id,
            "name": principal.display_name or principal.key_id,
            "roles": principal.role_names,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/logout")
async def logout(request: Request) -> JSONResponse:
    """End the browser session: its server-side record and its cookie."""
    sessions.drop(request.cookies.get(SESSION_COOKIE_NAME))
    response = JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return response
