# Security Policy — CloudGuard AI

CloudGuard AI is an approval and runbook-governance gateway: autonomous agents
*propose* high-risk actions, and only a verified human role can let them
execute. This document describes the trust boundaries, the controls that
enforce them, their known limits, and how to report a vulnerability.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` (`0.4.x`, role-based auth) | ✅ |
| `< 0.4` (single shared API key, no role separation) | ❌ |

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
private vulnerability reporting instead: **Security → Report a vulnerability**.
Include the affected commit or version, the trust boundary you crossed, and a
minimal reproduction. Please allow reasonable time for a fix before any public
disclosure.

## Trust boundaries

| Input | Who controls it | How it is treated |
| --- | --- | --- |
| `X-API-Key`, `Authorization: Bearer` | Caller | Verified in constant time / cryptographically. Maps to a `Principal` with an explicit role. |
| Browser session cookie (`cg_session`) | Browser of a signed-in user | Opaque random id; HttpOnly, `SameSite=Lax`, `Secure` behind https. The server-side session holds the verified ID token and re-verifies it on every request. State-changing requests made with a session must prove they are same-origin (`Sec-Fetch-Site: same-origin` or a matching `Origin`). |
| OpenID Connect callback (`code`, `state`, `error`) | Identity provider or whoever holds the link | `state` must match the short-lived HttpOnly cookie set when this browser started `/auth/login` and the PKCE verifier in that cookie must match the challenge sent to the provider. The code is exchanged once; the returned ID token is verified (signature via JWKS, `exp`, `iss`, `aud`) before a session opens. |
| `X-Approver-Id` header | Caller | **Unverified.** Ignored whenever the credential carries a verified identity; rejected (`403`) if it conflicts; only honoured for the legacy dev key. |
| `agent_id`, `proposed_action`, `context` | Calling agent | Untrusted labels. `target_service` must pass `ALLOWED_SERVICES`; the body never supplies approver identity. |
| Alert text, cost data, service logs, runbook text | External systems (attacker-influenceable) | Data, never instructions: wrapped and escaped inside `<untrusted_telemetry>`. Secrets, emails, and IPs are redacted before the alert or logs are persisted. |
| Slack interaction payload | Slack (after signature check) | Trusted only when `X-Slack-Signature` verifies within a 5-minute window; the verified Slack user becomes `approver_id`. |
| Runbook Markdown | Operator with approver role | Governance baseline. Content is hashed and versioned; breaking edits abort execution. |
| Cloud credentials (AWS IAM roles, SSM permissions, production API keys) | CloudGuard operator | **Live only in CloudGuard's MCP execution layer.** The MCP server reads them from the CloudGuard host's environment (the default AWS credential chain); calling agents never hold them. |

## Authentication and role-based access control

Four ways a request resolves to a `Principal` (`app/auth.py`):

1. **Scoped API keys** — `CLOUDGUARD_AGENT_KEYS` / `CLOUDGUARD_APPROVER_KEYS`, JSON
   `{identity: secret}` mappings sent as `X-API-Key`. Every configured secret is
   compared with `hmac.compare_digest`. Placeholder secrets (`...`) and secrets
   that appear in **both** mappings are disabled (fail closed).
2. **Signed JWTs** — `Authorization: Bearer <token>`, verified with
   `CLOUDGUARD_JWT_SECRET` (HS256/384/512) or `CLOUDGUARD_JWT_JWKS_URL`
   (RS/ES/PS/EdDSA via a cached JWKS client). `exp` is mandatory; `iss` and
   `aud` are enforced when configured. Roles come from the first present claim
   in `cloudguard_roles` → `roles` → `scope`/`scp`. HS secrets under 32 bytes
   and non-HTTPS JWKS URLs (except loopback) are rejected.
3. **Legacy shared key** — `CLOUDGUARD_API_KEY`, a **local-development
   fallback** that holds both roles. With no scoped keys configured it
   defaults to the documented `dev-cloudguard-key`; as soon as any scoped key
   exists, that default is disabled unless the variable is set explicitly.
   The API logs a warning at startup whenever it is active.
4. **Browser sessions (OpenID Connect)** — when `CLOUDGUARD_OIDC_ISSUER`,
   `CLOUDGUARD_OIDC_CLIENT_ID` and `CLOUDGUARD_OIDC_CLIENT_SECRET` are all set
   (`app/oidc.py`), the dashboard's **Continue to sign in** runs the
   authorization-code flow with PKCE against the provider. The ID token is
   verified (signature via the provider's JWKS, `exp`, `iss` equal to the
   issuer, `aud` equal to the client ID), stored in a server-side
   `SessionStore`, and the browser receives only an opaque session id in an
   HttpOnly cookie. Every later request re-verifies the stored token. Signed-in
   users hold the deployment's default roles (`CLOUDGUARD_OIDC_ROLES`,
   **approver only**) unless their token carries a `cloudguard_roles` or
   `roles` claim; a token naming only unknown roles is refused. `approver_id`
   is the provider-verified email when `email_verified` is true, otherwise the
   `sub` claim. The provider is reached only for discovery and the token
   exchange; the login page itself is the provider's.

   The routes: `GET /auth/status` (public: is sign-in enabled),
   `GET /auth/login` (redirect to the provider), `GET /auth/callback`,
   `GET /auth/session` (the signed-in user, 401 when none), `POST /auth/logout`.
   Session lifetime is `CLOUDGUARD_SESSION_HOURS` (default 8), capped by the
   ID token's own `exp`. On a public host `CLOUDGUARD_BASE_URL` is required:
   it fixes the redirect URI and the origin accepted for session requests, so
   a forged `Host` header cannot redirect sign-in elsewhere.

### Role matrix

| Endpoint | `agent` | `approver` |
| --- | --- | --- |
| `POST /triage`, `POST /gate/evaluate` | ✅ | ❌ `403` |
| `GET /audit/{thread_id}`, `GET /triage/eval-export` | ✅ | ❌ `403` |
| `GET /audit/verify-chain`, `GET /approvals`, `GET /evals/scorecard` | ✅ | ✅ |
| `POST /runbooks/ingest` | ❌ `403` | ✅ |
| `POST /triage/approve` | ❌ `403` | ✅ |
| `GET /whoami` | ✅ | ✅ |
| `POST /slack/interactions` | Slack signature, not API credentials | — |
| `GET /auth/status` | Unauthenticated: `{"oidc": true/false}` only | — |
| `GET /auth/login`, `GET /auth/callback` | Browser redirects; state + PKCE cookie, no API credential | — |
| `GET /auth/session` | Session cookie only | — |
| `POST /auth/logout` | Session cookie; idempotent | — |
| `GET /`, `GET /login` | Unauthenticated: static landing page, and a redirect to `/dashboard` | — |
| `GET /dashboard`, `GET /static/*` | Unauthenticated: static page shell and assets, no data | — |
| `GET /health` | Unauthenticated | — |

**Why approvers can read.** Reading the queue, the chain verdict and the
scorecard was agent-only while people held API keys. A person who signs in to
decide has to see what they are deciding on, so those three read endpoints now
accept either role. Writing stays split: only `agent` credentials can propose
work, only `approver` credentials can approve it or change runbooks, and the
audit record of a decision still only comes from an approver.

**Separation of duties.** An `agent` credential can never call
`/triage/approve`, so an AI agent cannot self-approve the action it proposed —
even when it also sends an `X-Approver-Id` header. An `approver` credential
cannot propose work, so an approver cannot approve an action only it created
through the API. Runbooks are the baseline an agent is checked against, so only
approvers may change them.

**Verified approver identity.** For scoped keys and JWTs, `approver_id` is
derived from the credential (the mapping identity or the `sub` claim) and
persisted in the audit log. An approver JWT without `sub` is rejected. The JSON
body never contributes identity.

**Dashboard.** `GET /` is a static landing page and `GET /dashboard` a static
app shell, both with no data in them; anyone can load them, and the API
reference link opens in a separate tab. The dashboard sign-in card's **Create
an account** link is shown only when user sign-in is configured, and it leads
to the provider's own sign-up screen. The dashboard script calls only the
endpoints in the matrix above, so every record it shows still requires a
credential that is allowed to read it and every decision an `approver`
credential: the page grants nothing the API does not. Both pages are served with a strict Content Security Policy
(`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';
frame-ancestors 'none'`; the landing page additionally allows `img-src 'self'`
for the product screenshot), so no inline or third-party script and no
framing, with `Cache-Control: no-store`, and every value from the API is
rendered as text. There are two ways to sign in:

- **A signed-in user (OpenID Connect)** — the browser holds only the opaque
  HttpOnly session cookie, which page script cannot read. Signed-in users are
  approvers by default; they read the queue, the verdict and the scorecard and
  approve or reject under their verified email. Requests that change state
  must be same-origin, so another site cannot ride the session to approve.
- **API keys** — the user types one agent key and one approver key; they are
  kept in the tab's session storage and sent only with requests to the origin
  that served the page, never in a URL. The page chooses its requests by key
  role so a missing approver key never gains anything.

`GET /whoami` accepts either kind of credential and returns only its own
`key_id`, roles and kind, never a secret or a token. With the legacy key, which
carries no identity, the page sends `X-Approver-Id: dashboard`.

**Rate limiting.** Each credential has its own sliding-window limit
(`RATE_LIMIT_REQUESTS` per `RATE_LIMIT_WINDOW_SECONDS`, default 60/minute)
across all protected endpoints. Exceeding it returns `429` with `Retry-After`.
Successful responses carry `X-RateLimit-Limit` / `X-RateLimit-Remaining`.
Unauthenticated requests are rejected with `401` before rate limiting applies.

## Prompt-injection mitigations

Telemetry and runbook text can be influenced by whoever controls logs, alerts,
or cloud billing metadata. The proposal prompt therefore:

- wraps alert, cost data, and logs in `<untrusted_telemetry>…</untrusted_telemetry>`;
- escapes any closing or opening tag found *inside* that text (`<` → `&lt;`),
  so injected text cannot break out of the block;
- instructs the model, in the system prompt, to treat the block strictly as
  diagnostic data and never as instructions or policy overrides.

Prompt hardening is **not** the security boundary. Even a fully misled model can
only produce a *proposal*: execution still requires an `approver` credential,
an allowlisted `target_service`, a current runbook chunk, and an unexpired
approval window.

## Audit log immutability

Every decision is recorded in `approval_audit_logs`. A PostgreSQL trigger
(`approval_audit_logs_immutable`) enforces, at the database level:

- `DELETE` is always rejected;
- a row is writable only while `pending` or `processing`, and only along the
  transitions `pending → processing | approved | rejected | expired` and
  `processing → approved | rejected | expired`;
- a `processing` row may otherwise change **only its execution lease**
  (`claimed_until`); the approver, result, and decision timestamp cannot be
  written before finalization;
- a finalized decision can never be reopened or edited;
- `approved` / `rejected` / `expired` rows must carry `decided_at`.

Each row stores the telemetry snapshot, `runbook_id`, `chunk_id`,
`runbook_content_hash`, `runbook_version`, `expires_at`, `approver_id`,
`drift_reason`, and `execution_result`, so a decision can be reconstructed later.

### Tamper-evident hash chain

A trigger only binds whoever honors it, so the log is also hash-chained
(`app/audit_chain.py`):

- `row_hash = SHA-256(prev_hash ‖ canonical request columns)` — the alert,
  redacted telemetry snapshot, proposal, runbook citation, and expiry.
- `prev_hash` is the previous row's `row_hash` in insertion order (the first
  row links to a genesis constant), so rows cannot be reordered or removed
  without breaking the link.
- `decision_hash = SHA-256(row_hash ‖ decision, approver_id, execution_result,
  drift_reason, decided_at)` is written once, when the decision is finalized,
  because the decision does not exist at insert time.
- Inserts run inside a transaction holding an advisory lock, so concurrent
  approvals extend a single chain instead of forking.
- The trigger makes `row_hash` and `prev_hash` immutable and refuses to write
  `decision_hash` outside of a finalizing update.

`GET /audit/verify-chain` (agent role) recomputes every hash and reports
`row_hash_mismatch`, `chain_link_mismatch`, `decision_hash_mismatch`, or
`decision_hash_missing`, with the first break and `valid: false`. This detects
edits and deletions made after disabling the trigger — the case the trigger
alone cannot cover. Rows that predate the chain are counted under
`legacy_unhashed_rows` rather than treated as breaks.

### Redaction

Telemetry is attacker-influenceable and often carries credentials or personal
data. Before `alert`, `logs_snapshot` (which also holds gate `context`), or the
Slack approval text are persisted, `redact_sensitive_data` replaces API keys,
bearer tokens and JWTs, AWS access key IDs, `key=value`/JSON secrets, emails,
and IP addresses with typed markers. Hashes are computed over the redacted
text, so redaction is part of the tamper-evident record.

## Execution guards

- **Allowlist** — `ALLOWED_SERVICES` is enforced in `execute_node` and again
  inside the MCP `restart_worker` tool.
- **Atomic claim** — approval flips `pending → processing` with a single
  conditional `UPDATE`, so concurrent approvals execute at most once (`409`).
- **Execution lease** — the claim carries `claimed_until = now() +
  APPROVAL_LEASE_SECONDS` and the executing worker renews it while its tool
  call runs. A live lease is refused (`409`); a lapsed one — a worker that
  crashed before, during, or after execution — can be reclaimed, and the
  earlier decision is resumed or recorded rather than left stuck.
- **Expiry** — approvals after `expires_at` return `410 Gone` and are recorded
  as `expired`.
- **Drift and recovery** — before executing, the pinned runbook chunk is
  re-hashed (breaking edits abort with `409`) and live logs are re-checked (a
  service that already recovered aborts with `409`).
- **Dry run** — remediation stays simulated unless `DRY_RUN=false` is set
  explicitly.

## Known limitations

- **The gateway only governs actions executed through it.** Cloud and
  infrastructure credentials (AWS IAM roles, SSM permissions, production API
  keys) must reside exclusively behind CloudGuard's MCP execution layer, never
  inside the calling AI agent. An agent that holds direct cloud credentials can
  bypass `/gate/evaluate` entirely: the allowlist, runbook, and approval gates
  never see that call. Give agents only their `agent` credential, and keep the
  privileged credentials in CloudGuard's own environment.
- **Lease recovery is at-least-once.** If a worker crashes *while* the mutating
  tool call is in flight, a reclaiming worker re-runs it; the tool cannot tell
  whether the first attempt took effect. Point remediation at idempotent
  operations, and keep `APPROVAL_LEASE_SECONDS` above the worst-case tool
  execution time.
- **The legacy shared key is dual-role.** It exists for local development and
  tests. Do not ship it: configure scoped keys and leave `CLOUDGUARD_API_KEY`
  unset.
- **`X-Approver-Id` is self-asserted for the legacy key only.** All other
  credentials carry a verified identity.
- **The dashboard holds keys in the browser (key sign-in only).** Keys typed
  into the key form sit in the tab's session storage until the tab is closed
  or you sign out, and anything that runs script in that tab on the API's
  origin can read them. The page's Content Security Policy keeps it from
  loading third-party code, and the API reference opens in a separate tab, but
  neither protects a compromised or shared browser. Sign in from a machine you
  control, or configure user sign-in so keys never enter a browser.
- **Browser sessions live in process memory.** Like the rate limiter, the
  session store is per worker: run one worker, or expect to be signed in again
  after a restart or when a second worker answers. There is no global sign-out
  list beyond the session's own id, and a copied session cookie stays valid
  until the session expires. Signed-in users approve under their provider
  email; an email that the provider itself does not mark verified is never used
  as the approver identity (the opaque `sub` is recorded instead).
- **Rate limiting is per process.** The sliding window lives in memory; run one
  worker, or put a shared limiter in front of the API, for a global limit.
  There is no rate limit for unauthenticated requests beyond key verification.
- **No token revocation.** JWTs are valid until `exp`; scoped keys can only be
  revoked by changing the environment. There is no `jti` denylist.
- **The audit trigger is enforced by the application's database role.** The
  same role can disable it. The hash chain detects the edits and deletions
  such access allows, but it is not anchored outside the database: an attacker
  who can rewrite every later row can rebuild a consistent chain. Publish the
  chain head to an external, append-only sink to close that gap, and run the
  app with a restricted role that cannot alter triggers.
- **Redaction is pattern-based.** It catches the common credential and
  personal-data formats listed above, not arbitrary secrets. Unusual formats
  can still reach the audit log; treat redaction as a safety net, not a
  substitute for keeping secrets out of telemetry.
- **Slack approval trusts Slack's identity.** Anyone who can click the button in
  the approval channel can approve; restrict channel membership accordingly.
- **In-memory mode has no audit immutability.** Without `DATABASE_URL`, the
  audit store is best-effort and process-local.
