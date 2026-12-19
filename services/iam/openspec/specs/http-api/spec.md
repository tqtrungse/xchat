# http-api Specification

## Purpose

Defines the rules that each IAM HTTP route shares: transport, request bodies,
the error format, temporary failures, and what a response must never contain.

## Requirements

### Requirement: Transport security
IAM SHALL serve HTTPS when `HTTP_SERVER_CERT_FILE` and `HTTP_SERVER_KEY_FILE`
are both set. IAM SHALL serve HTTP without TLS when both are empty. IAM SHALL
NOT start when only one of them is set. A client SHALL always reach IAM over
TLS: when IAM serves HTTP, a load balancer or a reverse proxy MUST end the TLS
of the clients, and the deployment MUST NOT let a client reach the port of IAM
directly. IAM SHALL log at start whether it serves TLS.

#### Scenario: Certificate and key
- **WHEN** `HTTP_SERVER_CERT_FILE` and `HTTP_SERVER_KEY_FILE` are both set
- **THEN** IAM serves HTTPS with this certificate

#### Scenario: TLS at the load balancer
- **WHEN** `HTTP_SERVER_CERT_FILE` and `HTTP_SERVER_KEY_FILE` are both empty
- **THEN** IAM serves HTTP without TLS

#### Scenario: Only one TLS file
- **WHEN** only one of `HTTP_SERVER_CERT_FILE` and `HTTP_SERVER_KEY_FILE` is set
- **THEN** IAM does not start and opens no database connection

### Requirement: Authenticated API prefix
IAM SHALL put each business route under `/api` and SHALL authenticate each request
under `/api` as `request-authentication` defines. The routes are
`POST /api/device/register`, `POST /api/device/ticket`, and `POST /api/device/logout`.

#### Scenario: Unknown route
- **WHEN** a client calls a path that has no route
- **THEN** IAM answers 404

### Requirement: Error response format
IAM SHALL answer each error with a JSON object that has `error` (a stable code)
and `error_description` (a constant text). The description SHALL NOT contain a
value of the request or the text of an internal error.

#### Scenario: Internal failure
- **WHEN** a database or signing operation fails
- **THEN** IAM answers 500 with `{"error":"internal_error","error_description":"internal error"}`
- **AND** IAM writes the cause only to its log

#### Scenario: Panic in a handler
- **WHEN** a handler panics
- **THEN** IAM answers 500 with the error `internal_error`
- **AND** IAM logs the panic and the stack

### Requirement: Request body limits and decoding
IAM SHALL read a JSON request body only up to the limit of its route: 2.5 KiB
(2560 bytes) for register and 1 KiB for ticket. A byte field in the body is
standard base64.

#### Scenario: Body too large
- **WHEN** the body is larger than the limit of the route
- **THEN** IAM answers 413 with the error `request_too_large`

#### Scenario: Body that does not decode
- **WHEN** the body is not valid JSON, or a field has the wrong type or base64
- **THEN** IAM answers 400 with the error `invalid_request_body`

### Requirement: Temporary failures
IAM SHALL answer 503 with the error `busy` and the header `Retry-After: 1` when a
new try of the same request can succeed. This covers a lock conflict in the
database and the end of the deadline of the use case. A full limiter table of
`POST /api/device/ticket` is the only exception: IAM answers 503 `busy` with a
random `Retry-After` of 5 to 10 seconds, as `device-ticket` defines.

#### Scenario: Use case deadline
- **WHEN** the use case does not finish before `HTTP_REGISTER_DEVICE_TIMEOUT` (default 3s), `HTTP_ISSUE_DEVICE_TICKET_TIMEOUT` (default 1s), or `HTTP_LOGOUT_TIMEOUT` (default 1s)
- **THEN** IAM answers 503 `busy` with `Retry-After: 1`

#### Scenario: Full limiter table
- **WHEN** the limiter of `POST /api/device/ticket` has no free bucket for a new user
- **THEN** IAM answers 503 `busy` with a `Retry-After` from 5 to 10 seconds, not 1

### Requirement: No caching
IAM SHALL send `Cache-Control: no-store` on each response, because a response can
hold a ticket or an ID.

#### Scenario: Any response
- **WHEN** IAM answers any request
- **THEN** the response has `Cache-Control: no-store`

### Requirement: Access log without secrets
IAM SHALL write one access log entry for each request, except the health probes.
The entry SHALL NOT contain the query string, the `Authorization` header, or the
request body.

#### Scenario: Register request
- **WHEN** a client calls `POST /api/device/register`
- **THEN** the log entry has the method, the route pattern, the status, the latency, and the client IP
- **AND** it has no token, password value, or key

### Requirement: Forwarding headers only from trusted proxies
IAM SHALL take the client IP from `X-Forwarded-For` or `X-Real-IP` only when the
TCP peer is in `HTTP_SERVER_TRUSTED_PROXIES`, a comma-separated list of IP
addresses and CIDR ranges. The list is empty by default, and then IAM trusts no
forwarding header. The list SHALL contain only the addresses of the load
balancers. IAM SHALL NOT start when an item of the list is not an IP address or
a CIDR range.

#### Scenario: Spoofed header
- **WHEN** a client that is not a trusted proxy sends `X-Forwarded-For: 10.0.0.1`
- **THEN** the access log records the IP of the TCP peer

#### Scenario: Request through a trusted proxy
- **WHEN** the TCP peer is in `HTTP_SERVER_TRUSTED_PROXIES` and the request has `X-Forwarded-For: 198.51.100.1, 203.0.113.7`
- **THEN** the access log records `203.0.113.7`, the last address that is not a trusted proxy

#### Scenario: Trusted proxy not valid
- **WHEN** an item of `HTTP_SERVER_TRUSTED_PROXIES` is not an IP address or a CIDR range
- **THEN** IAM does not start and opens no database connection
