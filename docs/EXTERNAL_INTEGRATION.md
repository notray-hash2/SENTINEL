# Web Application Security Event Integration

External applications send normalized security events to `POST /api/ingest`
using a dedicated integration credential. Do not use an administrator password
or browser login session. Each integration is associated with one SENTINEL
host; SENTINEL derives both host and application identity from the credential,
not from event fields.

## 1. Register an integration

As an Admin, register a monitored host (or select an existing host), then
create an integration in **Configuration → Integration Management**. Each
application should have its own integration and credential. The creation API
returns the credential once:

```json
POST /api/integrations
{"name":"Customer Portal","host_id":1}
```

SENTINEL generates a high-entropy `siem_` credential and stores only its
password hash. Store the returned value in the application's secret manager;
never put it in source control, event payloads, or logs. Use HTTPS and validate
the server certificate outside local development.

Revocation and replacement are available at:

- `POST /api/integrations/<id>/revoke`
- `POST /api/integrations/<id>/regenerate`

## 2. Send events

```python
import os
import uuid
import requests

payload = {
    "client_event_id": str(uuid.uuid4()),
    "timestamp": "2026-12-23T12:00:00Z",
    "event_type": "FAILED_LOGIN",
    "source_ip": "203.0.113.10",
    "user": "attendance-user",
    "message": "Authentication failed",
    "http_method": "POST",
    "request_path": "/login",
    "http_status_code": 401,
}

response = requests.post(
    os.environ["SENTINEL_URL"].rstrip("/") + "/api/ingest",
    headers={"X-Integration-Credential": os.environ["SENTINEL_CREDENTIAL"]},
    json=payload,
    timeout=5,
)
response.raise_for_status()
```

Required fields are `timestamp`, `event_type`, and `message`. `source_ip` is
optional and, when present, must be a valid IPv4 or IPv6 address. The legacy
`source` field is still accepted; IP values are normalized, while non-IP labels
are not stored as source IPs. If the client address is unavailable, omit the
field; SENTINEL stores it as unknown rather than inventing an address. The
authenticated application is responsible for reporting the originating
client's address: use server-side request information, and trust forwarded
headers only when they come from a specifically configured trusted proxy.
Never blindly trust a caller-supplied `X-Forwarded-For` value or report the
integration server's own address as the client. Timestamps should be ISO 8601
with `Z` or an explicit UTC offset; SENTINEL normalizes offset timestamps to
UTC before storage. Optional fields are `user`, `raw_log`, `device_name`,
`file_path`, `client_event_id`, `http_method`, `request_path`, and
`http_status_code`.

`client_event_id` should be a UUID generated once for an event and reused on
retries. SENTINEL deduplicates that ID within the authenticated integration;
different integrations may independently use the same ID. Reusing an ID with
different normalized event data returns `409 Conflict`; send a new UUID for a
distinct finding. For older clients that omit it, SENTINEL deduplicates only
when the timestamp, event type, source, user, message, raw evidence,
device/file details, and HTTP metadata all match. Ingestion origin is excluded
to preserve deduplication when identical evidence is re-imported or collected.

HTTP method and request path must be supplied together. The method is limited
to 16 letters; the path is limited to 500 characters, must start with `/`, and
must not contain a query string or fragment. Status codes must be integers
from 100 to 599. `HTTP_REQUEST` requires a method and path; use it for
request-volume monitoring. `HTTP_ERROR` requires a 4xx or 5xx status.
`SUSPICIOUS_REQUEST` requires method and path, and represents a finding
reported by the application itself. Do not send query strings, request bodies,
passwords, tokens, cookies,
authorization headers, or other secrets. Credential-like values in `message`
and `raw_log` are redacted, but integrations must not rely on redaction as a
substitute for data minimization.

Supported external event types include:

- Authentication/account: `FAILED_LOGIN`, `INVALID_USER`,
  `WIN_FAILED_LOGIN`, `SUCCESSFUL_LOGIN`, `LOGOUT`, `ACCOUNT_LOCKOUT`,
  `PASSWORD_CHANGE`
- Web request: `HTTP_REQUEST`, `HTTP_ERROR`, `SUSPICIOUS_REQUEST`
- Existing Windows/Linux integrations: `SUDO_USAGE`, `EXPLICIT_CREDENTIALS`,
  `ADMIN_LOGON`, `ACCOUNT_CREATED`, `ACCOUNT_ENABLED`,
  `GROUP_MEMBER_ADDED`, `PASSWORD_RESET`, `AUDIT_LOG_CLEARED`,
  `ACCOUNT_DELETED`, `PROCESS_CREATED`, and `USB_DEVICE_CONNECTED`

`host_id`, integration identity, origin, severity, alert IDs, and detection
results are server-controlled and cannot be set by an integration. Existing
optional fields and single-event JSON requests remain supported.

The request body limit is configurable with `MAX_INGEST_BYTES` and defaults to
64 KiB. The per-IP rate limit is configurable with `INGEST_RATE_LIMIT` and
defaults to 60 requests per minute.

## 3. Detection behavior

- **R-01** raises a medium-severity alert for repeated failures grouped by
  host, application, source IP, and account. Defaults are five failures in ten
  minutes.
- **R-11** raises a high-severity alert when the same account receives at least
  the R-01 threshold from multiple globally routable source addresses in the
  same window. Distinct RFC1918/IPv6 ULA addresses can raise a separate
  medium-severity internal alert. Loopback, link-local, reserved, and invalid
  addresses are excluded.
- **R-12** raises a medium-severity heuristic alert after the configured number
  of `HTTP_REQUEST` or `HTTP_ERROR` events from the same application, source,
  event type, method, and normalized path inside the time window. Duplicate
  slashes and a trailing slash are normalized; path case is preserved.
  Authentication and suspicious-request events do not count as HTTP traffic.
  The defaults are 60 matching requests in 60 seconds, configured with
  `DETECTION_HTTP_REQUEST_THRESHOLD` and
  `DETECTION_HTTP_REQUEST_WINDOW_SECONDS`. Tune this for the application's
  traffic before enabling alert response workflows.
- **R-13** alerts on an application-provided `SUSPICIOUS_REQUEST` signal and
  preserves the supplied path and application identity. SENTINEL does not
  independently claim to detect SQL injection, XSS, or a specific exploit.

Alerts are deduplicated by rule and stored event. Rules R-12 and R-13 have no
MITRE ATT&CK mapping: request volume or a generic application signal alone
does not prove a specific technique.

The startup schema upgrade adds nullable event fields and restores
model-declared indexes without rewriting or deleting event rows. If a legacy
database already has duplicate non-null integration/event UUID pairs, startup
stops with recovery guidance instead of deleting records to create the unique
index. Back up the database, inspect the duplicate rows, preserve distinct
evidence with distinct IDs, and restart after safely reconciling the conflict.

## 4. Response codes and lifecycle

Status codes:

- `201` event accepted and stored
- `202` event accepted but de-duplicated
- `400` malformed payload or JSON
- `400` invalid fields, unsupported event type, or forbidden server-controlled
  or secret-bearing fields
- `409` a `client_event_id` was reused for different event data
- `401` missing, invalid, or revoked credential
- `413` oversized payload
- `415` wrong content type
- `429` rate limit exceeded
- `500` ingestion failure

Revoke or regenerate credentials in Integration Management, or use:

- `POST /api/integrations/<id>/revoke`
- `POST /api/integrations/<id>/regenerate`

The admin-only management API remains available:

```http
GET  /api/integrations
POST /api/integrations
POST /api/integrations/<id>/revoke
POST /api/integrations/<id>/regenerate
```

Run [the example application](../examples/external_flask_app.py) locally with:

```bash
set SENTINEL_URL=http://127.0.0.1:5000
set SENTINEL_INTEGRATION_CREDENTIAL=<credential-from-integration-create>
python examples/external_flask_app.py
```

Then POST or open `/security-event` on the example application. This example
uses demonstration data only. A real application should use its current UTC
timestamp, observed client address, a newly generated event UUID, and an HTTPS
SENTINEL URL.

## 5. Integrating MIMSA QR Attendance

1. In SENTINEL, create or select the host representing the authorized MIMSA
   deployment, then create a uniquely named integration for MIMSA.
2. Store its one-time credential in MIMSA's deployment secret manager as
   `SENTINEL_CREDENTIAL`; configure `SENTINEL_URL` with the HTTPS endpoint.
3. Add a small server-side event sender using the request above. Send events
   only after the corresponding authentication/account action has completed:
   `FAILED_LOGIN`, `SUCCESSFUL_LOGIN`, `LOGOUT`, `ACCOUNT_LOCKOUT`, or
   `PASSWORD_CHANGE`. Use the application's actual audit outcome, not a client
   supplied assertion.
4. Include the observed client IP, a UTC timestamp, and a UUID created once
   per audit event. For HTTP context, include method, path without query
   parameters, and response status. Send one `HTTP_REQUEST` event per request
   when R-12 request-volume monitoring is desired; HTTP metadata attached to a
   login event is contextual and does not count as an HTTP request. Do not
   include credentials or session data. For a failed login, include the
   attempted username and a concise failure message, never the submitted
   password. Obtain the client IP from the MIMSA request context; do not use
   SENTINEL's connection address, which would identify MIMSA's server.
5. Use short timeouts and a bounded retry queue. Reuse the same event UUID for
   retries; do not generate a new ID when retrying. Never let failure to send
   telemetry change the user's authentication result.
6. Verify a test event appears in SENTINEL with MIMSA's integration name and
   associated host, then verify a repeated failed-login sequence produces the
   expected alert. Revoke the credential if it is exposed or no longer needed.

This repository does not include MIMSA code or an SDK, so the exact hook
locations and framework-specific integration steps must be confirmed in the
MIMSA application itself.
