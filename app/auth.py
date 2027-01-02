"""CloudGuard AI — role-based authentication and authorization (RBAC).

Every request to a protected endpoint resolves to a :class:`Principal` holding
one or both of two roles:

* ``agent``    — may propose work (``/triage``, ``/gate/evaluate``) and read
  audit/eval data. It can **never** approve: ``/triage/approve`` answers
  ``403 Forbidden`` so an AI agent cannot self-approve its own actions.
* ``approver`` — may approve/reject (``/triage/approve``) and manage runbooks
  (``/runbooks/ingest``). ``approver_id`` is derived from the verified
  credential identity, never from an unverified header.

Accepted credentials:

* Scoped API keys from ``CLOUDGUARD_AGENT_KEYS`` / ``CLOUDGUARD_APPROVER_KEYS``
  (JSON ``{identity: secret}`` mappings) presented as ``X-API-Key``.
* Signed JWTs (``Authorization: Bearer``) verified with
  ``CLOUDGUARD_JWT_SECRET`` (HS*) or ``CLOUDGUARD_JWT_JWKS_URL``
  (RS/ES/PS/EdDSA). Roles come from the ``cloudguard_roles``, ``roles``, or
  ``scope`` claim (the first one present wins).
* Browser sessions for people who sign in through OpenID Connect (see
  ``app/oidc.py``): an HttpOnly cookie holds an opaque session id, the
  verified ID token stays server-side, and every request re-verifies it.
  Signed-in users hold the deployment's default roles
  (``CLOUDGUARD_OIDC_ROLES``, approver only) unless the token names roles.
* The legacy shared ``CLOUDGUARD_API_KEY``: a local-dev fallback that keeps
  both roles so existing scripts and tests keep working.

Every authenticated request is rate limited per credential (sliding window).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlparse

import jwt
from fastapi import Cookie, Depends, HTTPException, Request, Response, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import (
    get_agent_key_mapping,
    get_api_key,
    get_approver_key_mapping,
    get_jwt_audience,
    get_jwt_issuer,
    get_jwt_jwks_url,
    get_jwt_secret,
    get_oidc_default_roles,
    get_oidc_settings,
    get_public_base_url,
    get_rate_limit_requests,
    get_rate_limit_window_seconds,
)

logger = logging.getLogger(__name__)

HMAC_ALGORITHMS = ("HS256", "HS384", "HS512")
ASYMMETRIC_ALGORITHMS = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "EdDSA",
)
ROLE_CLAIMS = ("cloudguard_roles", "roles", "scope", "scp")
# A sign-in token names its roles with one of these; ``scope`` is excluded
# because OpenID Connect login always requests scopes such as "openid email".
SESSION_ROLE_CLAIMS = ("cloudguard_roles", "roles")
JWKS_CACHE_SECONDS = 300.0
BUCKETS_BEFORE_PRUNE = 10_000
SESSION_COOKIE_NAME = "cg_session"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

api_key_scheme = APIKeyHeader(
    name="X-API-Key",
    scheme_name="CloudGuardApiKey",
    description=(
        "CloudGuard API key. Agent keys come from CLOUDGUARD_AGENT_KEYS and "
        "approver keys from CLOUDGUARD_APPROVER_KEYS; the legacy "
        "CLOUDGUARD_API_KEY keeps both roles for local development."
    ),
    auto_error=False,
)
bearer_scheme = HTTPBearer(
    scheme_name="CloudGuardBearer",
    description=(
        "Signed JWT carrying a CloudGuard role claim (cloudguard_roles, roles, "
        "or scope) with a mandatory exp."
    ),
    auto_error=False,
)
approver_id_scheme = APIKeyHeader(
    name="X-Approver-Id",
    scheme_name="ApproverIdentity",
    description=(
        "Approver identity. Only required with the legacy shared dev key; "
        "ignored when the credential carries a verified identity and rejected "
        "(403) when it conflicts with it."
    ),
    auto_error=False,
)


class Role(str, Enum):
    """Coarse-grained capability granted to a credential."""

    AGENT = "agent"
    APPROVER = "approver"


@dataclass(frozen=True)
class Principal:
    """Authenticated caller resolved from an API key, a signed JWT, or a browser session."""

    key_id: str
    roles: frozenset[Role]
    identity: str | None = None
    kind: Literal["api_key", "jwt", "dev_key", "session"] = "api_key"
    # Friendly label for a signed-in user (name or email); None for credentials.
    display_name: str | None = None

    def has_role(self, role: Role) -> bool:
        return role in self.roles

    @property
    def role_names(self) -> list[str]:
        return sorted(role.value for role in self.roles)

    @property
    def rate_limit_key(self) -> str:
        return f"{self.kind}:{self.key_id}"


@dataclass(frozen=True)
class RateLimitDecision:
    """Outcome of one sliding-window check."""

    allowed: bool
    limit: int
    remaining: int
    retry_after: int


# ---------------------------------------------------------------------------
# Static API keys (scoped per-agent/per-approver + legacy shared dev key)
# ---------------------------------------------------------------------------

_static_cache: (
    tuple[tuple[dict[str, str], dict[str, str], str], dict[str, Principal]] | None
) = None


def _static_principals() -> dict[str, Principal]:
    """Return the active ``secret -> Principal`` table (rebuilt when env changes).

    A secret listed in both the agent and approver mappings is ambiguous and
    therefore dropped, so that credential fails closed instead of silently
    gaining approval rights.
    """
    global _static_cache
    agent_keys = get_agent_key_mapping()
    approver_keys = get_approver_key_mapping()
    legacy_key = get_api_key()
    if _static_cache is not None and _static_cache[0] == (agent_keys, approver_keys, legacy_key):
        return _static_cache[1]

    ambiguous = set(agent_keys.values()) & set(approver_keys.values())
    if ambiguous:
        logger.warning(
            "%d secret(s) are present in both CLOUDGUARD_AGENT_KEYS and "
            "CLOUDGUARD_APPROVER_KEYS; those credentials are disabled.",
            len(ambiguous),
        )
    table: dict[str, Principal] = {}
    for key_id, secret in agent_keys.items():
        if secret not in ambiguous:
            table[secret] = Principal(
                key_id=f"agent:{key_id}",
                roles=frozenset({Role.AGENT}),
                kind="api_key",
            )
    for approver_id, secret in approver_keys.items():
        if secret not in ambiguous:
            table[secret] = Principal(
                key_id=f"approver:{approver_id}",
                roles=frozenset({Role.APPROVER}),
                identity=approver_id,
                kind="api_key",
            )
    if legacy_key and legacy_key not in table and legacy_key not in ambiguous:
        table[legacy_key] = Principal(
            key_id="legacy",
            roles=frozenset({Role.AGENT, Role.APPROVER}),
            kind="dev_key",
        )
    _static_cache = ((agent_keys, approver_keys, legacy_key), table)
    return table


def _resolve_static_key(supplied: str) -> Principal | None:
    """Match a presented key against every configured secret in constant time."""
    if not supplied:
        return None
    supplied_bytes = supplied.encode("utf-8")
    # Compare against all secrets (no early exit) so timing does not reveal
    # which position in the table a valid secret occupies.
    matches = [
        principal
        for secret, principal in _static_principals().items()
        if hmac.compare_digest(supplied_bytes, secret.encode("utf-8"))
    ]
    return matches[0] if matches else None


# ---------------------------------------------------------------------------
# Signed JWT bearer tokens
# ---------------------------------------------------------------------------

_jwk_clients: dict[str, jwt.PyJWKClient] = {}


def _jwk_client(url: str) -> jwt.PyJWKClient:
    """Return a cached JWKS client for ``url`` (keys are cached and refreshed)."""
    client = _jwk_clients.get(url)
    if client is None:
        client = jwt.PyJWKClient(url, cache_keys=True, lifespan=JWKS_CACHE_SECONDS)
        _jwk_clients[url] = client
    return client


def _roles_in(raw: Any) -> set[Role]:
    """Collect the recognized role names in a claim value (list or space-separated string)."""
    items = raw if isinstance(raw, (list, tuple, set)) else str(raw).split()
    roles: set[Role] = set()
    for item in items:
        # Accept plain ("approver") and namespaced ("cloudguard.approver") names.
        name = str(item).strip().lower().rsplit(".", 1)[-1]
        if name in Role._value2member_map_:
            roles.add(Role(name))
    return roles


def _roles_from_claims(claims: Mapping[str, Any]) -> frozenset[Role]:
    """Read roles from the first present claim in ROLE_CLAIMS (list or string)."""
    for claim in ROLE_CLAIMS:
        raw = claims.get(claim)
        if raw is None:
            continue
        return frozenset(_roles_in(raw))
    return frozenset()


def _principal_from_jwt(token: str, claims: Mapping[str, Any]) -> Principal | None:
    roles = _roles_from_claims(claims)
    if not roles:
        logger.info("Rejected bearer JWT without a CloudGuard role claim")
        return None
    identity = str(claims.get("sub") or "").strip()
    if Role.APPROVER in roles and not identity:
        # Approvals must be attributable, so approver tokens need a subject.
        logger.warning("Rejected approver bearer JWT without a subject (sub) claim")
        return None
    key_id = identity or "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
    return Principal(
        key_id=key_id,
        roles=roles,
        identity=identity or None,
        kind="jwt",
    )


def _decode_token(
    token: str, *, jwks_url: str, secret: str, issuer: str, audience: str
) -> dict[str, Any] | None:
    """Verify a JWT's signature and ``exp`` (plus ``iss``/``aud`` when given); return its claims.

    Fails closed: returns None when neither verifier is configured, when the
    token's algorithm is not one of the configured verifiers', or on any error.
    """
    if not secret and not jwks_url:
        return None
    try:
        algorithm = jwt.get_unverified_header(token).get("alg")
        kwargs: dict[str, Any] = {"options": {"require": ["exp"]}}
        if audience:
            kwargs["audience"] = audience
        if issuer:
            kwargs["issuer"] = issuer
        if algorithm in HMAC_ALGORITHMS and secret:
            return jwt.decode(token, secret, algorithms=list(HMAC_ALGORITHMS), **kwargs)
        if algorithm in ASYMMETRIC_ALGORITHMS and jwks_url:
            signing_key = _jwk_client(jwks_url).get_signing_key_from_jwt(token)
            return jwt.decode(
                token, signing_key.key, algorithms=list(ASYMMETRIC_ALGORITHMS), **kwargs
            )
    except jwt.PyJWTError as exc:
        logger.info("Rejected JWT: %s", type(exc).__name__)
        return None
    except Exception:
        logger.exception("JWT verification failed unexpectedly")
        return None
    return None


def verify_jwt(token: str) -> Principal | None:
    """Verify a bearer JWT (signature, ``exp``, and optional ``iss``/``aud``).

    Returns None when JWT auth is disabled, the token is invalid, or it carries
    no CloudGuard role. Verification fails closed on any error.
    """
    claims = _decode_token(
        token,
        jwks_url=get_jwt_jwks_url(),
        secret=get_jwt_secret(),
        issuer=get_jwt_issuer(),
        audience=get_jwt_audience(),
    )
    if claims is None:
        return None
    return _principal_from_jwt(token, claims)


# ---------------------------------------------------------------------------
# Per-credential sliding-window rate limiting
# ---------------------------------------------------------------------------


class SlidingWindowRateLimiter:
    """In-memory sliding-window limiter with one bucket per credential.

    State is per process: run a single worker, or put a shared limiter in
    front of the API, when you need a global limit.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, *, limit: int, window_seconds: float) -> RateLimitDecision:
        """Record one request for ``key`` and report whether it fits the window."""
        if limit <= 0:
            return RateLimitDecision(allowed=True, limit=limit, remaining=limit, retry_after=0)
        now = self.clock()
        with self._lock:
            if len(self._events) >= BUCKETS_BEFORE_PRUNE:
                self._prune(now - window_seconds)
            events = self._events.setdefault(key, deque())
            cutoff = now - window_seconds
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, math.ceil(events[0] + window_seconds - now))
                return RateLimitDecision(allowed=False, limit=limit, remaining=0, retry_after=retry_after)
            events.append(now)
            return RateLimitDecision(allowed=True, limit=limit, remaining=limit - len(events), retry_after=0)

    def _prune(self, cutoff: float) -> None:
        for key in [key for key, events in self._events.items() if not events or events[-1] <= cutoff]:
            del self._events[key]

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


rate_limiter = SlidingWindowRateLimiter()


# ---------------------------------------------------------------------------
# Browser sessions (OpenID Connect sign-in)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SessionRecord:
    """A signed-in browser session: the ID token plus everything that verifies it."""

    token: str
    jwks_url: str
    issuer: str
    audience: str
    expires_at: float


class SessionStore:
    """In-memory sessions for signed-in users, keyed by an unguessable id.

    State is per process, like the rate limiter: run a single worker, and
    accept that a restart asks people to sign in again.
    """

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._records: dict[str, SessionRecord] = {}
        self._lock = threading.Lock()

    def put(self, record: SessionRecord) -> str:
        """Store ``record`` and return a fresh opaque session id."""
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._prune()
            self._records[session_id] = record
        return session_id

    def get(self, session_id: str | None) -> SessionRecord | None:
        """Return the live record for ``session_id``, dropping it once expired."""
        if not session_id:
            return None
        with self._lock:
            record = self._records.get(session_id)
            if record is None:
                return None
            if record.expires_at <= self.clock():
                del self._records[session_id]
                return None
            return record

    def drop(self, session_id: str | None) -> None:
        with self._lock:
            self._records.pop(session_id or "", None)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def _prune(self) -> None:
        now = self.clock()
        for key in [key for key, record in self._records.items() if record.expires_at <= now]:
            del self._records[key]


sessions = SessionStore()


def _session_roles(claims: Mapping[str, Any]) -> frozenset[Role]:
    """Roles for a signed-in user: the token's own, or else the deployment's default.

    When the token names roles, only the names it names count, so a token that
    says "viewer" gets nothing rather than silently gaining the default role.
    """
    named = [claims[claim] for claim in SESSION_ROLE_CLAIMS if claims.get(claim) is not None]
    if not named:
        return frozenset(Role(name) for name in get_oidc_default_roles())
    roles: set[Role] = set()
    for raw in named:
        roles |= _roles_in(raw)
    return frozenset(roles)


def _session_principal(claims: Mapping[str, Any]) -> Principal | None:
    subject = str(claims.get("sub") or "").strip()
    if not subject:
        logger.warning("Refused sign-in token without a subject (sub) claim")
        return None
    roles = _session_roles(claims)
    if not roles:
        logger.warning("Refused sign-in token whose roles CloudGuard does not recognize")
        return None
    # Only a provider-verified email may stand for the person in the audit log.
    email = str(claims.get("email") or "").strip()
    identity = email if email and claims.get("email_verified") is True else subject
    name = str(claims.get("name") or "").strip() or identity
    return Principal(
        key_id=identity,
        roles=roles,
        identity=identity,
        kind="session",
        display_name=name,
    )


def create_session(
    id_token: str | None,
    *,
    jwks_url: str,
    issuer: str,
    audience: str,
    ttl_seconds: float,
) -> str | None:
    """Open a browser session for a sign-in ID token; return its opaque session id.

    The token must verify (signature, expiry, issuer, audience) and carry a
    subject and a usable role. The session never outlives the token itself.
    """
    if not id_token:
        return None
    claims = _decode_token(
        id_token,
        jwks_url=jwks_url,
        secret=get_jwt_secret(),
        issuer=issuer,
        audience=audience,
    )
    if claims is None or _session_principal(claims) is None:
        logger.info("Refused to open a session for an ID token that failed verification")
        return None
    expires_at = min(time.time() + ttl_seconds, float(claims["exp"]))
    if expires_at <= time.time():
        return None
    return sessions.put(
        SessionRecord(
            token=id_token,
            jwks_url=jwks_url,
            issuer=issuer,
            audience=audience,
            expires_at=expires_at,
        )
    )


def resolve_session(session_id: str | None) -> Principal | None:
    """Re-verify the signed-in user behind ``session_id``; None when the session is gone."""
    record = sessions.get(session_id)
    if record is None:
        return None
    claims = _decode_token(
        record.token,
        jwks_url=record.jwks_url,
        secret=get_jwt_secret(),
        issuer=record.issuer,
        audience=record.audience,
    )
    if claims is None:
        sessions.drop(session_id)
        return None
    return _session_principal(claims)


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _require_same_origin(request: Request) -> None:
    """Refuse a cookie-authenticated state change that another site triggered.

    A browser marks its own requests ``Sec-Fetch-Site: same-origin``; older
    ones are checked on ``Origin``. Without either proof the request fails.
    """
    site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if site in ("same-origin", "none"):
        return
    origin = (request.headers.get("origin") or "").strip().lower()
    allowed = {_origin(str(request.base_url))}
    configured = get_public_base_url()
    if configured:
        allowed.add(_origin(configured))
    if origin and origin in allowed:
        return
    raise HTTPException(
        status_code=403,
        detail=(
            "Cross-site requests are refused for signed-in sessions. Send the "
            "request from the dashboard's own origin."
        ),
    )


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------


def authenticate(
    request: Request,
    response: Response,
    x_api_key: str | None = Security(api_key_scheme),
    authorization: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    cg_session: str | None = Cookie(
        default=None, alias=SESSION_COOKIE_NAME, include_in_schema=False
    ),
) -> Principal:
    """Resolve the caller's credential and apply the per-key sliding-window limit.

    Credentials are tried in turn: scoped or legacy API key, bearer JWT, then
    the browser session cookie. A session may only change state when the
    request provably comes from this origin.
    """
    principal = _resolve_static_key((x_api_key or "").strip())
    if principal is None and authorization is not None:
        principal = verify_jwt(authorization.credentials)
    if principal is None:
        principal = resolve_session(cg_session)
    if principal is None:
        raise HTTPException(
            status_code=401,
            detail=(
                "Invalid or missing credentials: supply a valid X-API-Key or "
                "Authorization: Bearer <token>, or sign in through the dashboard."
            ),
            headers={"WWW-Authenticate": "ApiKey, Bearer"},
        )
    if principal.kind == "session" and request.method.upper() not in SAFE_METHODS:
        _require_same_origin(request)

    limit = get_rate_limit_requests()
    window_seconds = get_rate_limit_window_seconds()
    decision = rate_limiter.check(
        principal.rate_limit_key, limit=limit, window_seconds=window_seconds
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Rate limit exceeded for credential '{principal.key_id}': "
                f"{limit} requests per {window_seconds:g}s window. "
                f"Retry after {decision.retry_after} seconds."
            ),
            headers={
                "Retry-After": str(decision.retry_after),
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": "0",
            },
        )
    response.headers["X-RateLimit-Limit"] = str(limit)
    response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
    return principal


def _forbidden_detail(principal: Principal, roles: tuple[Role, ...]) -> str:
    if Role.APPROVER in roles and principal.has_role(Role.AGENT):
        return (
            f"Agent credentials cannot approve remediation (credential "
            f"'{principal.key_id}' has role 'agent'). An AI agent can never "
            "self-approve: use an approver-scoped key (CLOUDGUARD_APPROVER_KEYS), "
            "an approver JWT, or the Slack approval buttons."
        )
    required = "/".join(sorted(role.value for role in roles))
    return (
        f"Credential '{principal.key_id}' has role(s) {principal.role_names} "
        f"but this endpoint requires '{required}'."
    )


def require_role(*roles: Role) -> Callable[..., Principal]:
    """Build a FastAPI dependency admitting only credentials holding one of ``roles``."""

    def dependency(
        request: Request, principal: Principal = Depends(authenticate)
    ) -> Principal:
        if not any(principal.has_role(role) for role in roles):
            logger.warning(
                "Forbidden %s %s by credential '%s' (roles=%s, required=%s)",
                request.method,
                request.url.path,
                principal.key_id,
                principal.role_names,
                [role.value for role in roles],
            )
            raise HTTPException(status_code=403, detail=_forbidden_detail(principal, roles))
        return principal

    return dependency


require_agent_role = require_role(Role.AGENT)
require_approver_role = require_role(Role.APPROVER)
# Reading the approval queue, the chain verdict and the scorecard: agents keep
# their access, and a person who signs in to decide needs to see what they are
# deciding on. Anything with either role qualifies.
require_reader_role = require_role(Role.AGENT, Role.APPROVER)


def resolve_approver_id(
    principal: Principal = Depends(require_approver_role),
    x_approver_id: str | None = Security(approver_id_scheme),
) -> str:
    """Return the verified approver identity for an approval decision.

    Scoped approver keys and JWTs carry a verified identity which is always
    used; a conflicting ``X-Approver-Id`` is rejected (403). Only the legacy
    dev key has no identity, so it still requires the header (400 when missing).
    """
    claimed = (x_approver_id or "").strip()
    if principal.identity:
        if claimed and claimed != principal.identity:
            raise HTTPException(
                status_code=403,
                detail=(
                    "X-Approver-Id does not match the authenticated approver "
                    f"identity ('{principal.identity}'); omit the header or make it match."
                ),
            )
        return principal.identity
    if not claimed:
        raise HTTPException(
            status_code=400,
            detail="X-Approver-Id header is required for approval decisions.",
        )
    return claimed


def auth_config_summary() -> dict[str, Any]:
    """Summarize the active auth configuration (never secrets) for startup logs."""
    principals = _static_principals().values()
    return {
        "agent_keys": sum(1 for p in principals if p.kind == "api_key" and p.has_role(Role.AGENT)),
        "approver_keys": sum(1 for p in principals if p.kind == "api_key" and p.has_role(Role.APPROVER)),
        "legacy_shared_key": any(p.kind == "dev_key" for p in principals),
        "jwt": "jwks" if get_jwt_jwks_url() else "hs*" if get_jwt_secret() else "disabled",
        "user_sign_in": "configured" if get_oidc_settings() else "disabled",
        "rate_limit": f"{get_rate_limit_requests()}/{get_rate_limit_window_seconds():g}s",
    }
