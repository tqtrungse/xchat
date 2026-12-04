# http-api Specification

## Purpose

Defines the rules that each IAM HTTP route shares: transport, request bodies,
the error format, temporary failures, and what a response must never contain.

## Requirements

### Requirement: HTTPS only
IAM SHALL serve its API only over HTTPS. IAM SHALL NOT start without a
certificate file and a key file.

#### Scenario: Missing certificate
- **WHEN** `HTTP_SERVER_CERT_FILE` or `HTTP_SERVER_KEY_FILE` is empty
- **THEN** IAM does not start

### Requirement: Authenticated API prefix
IAM SHALL put each business route under `/api` and SHALL authenticate each request
under `/api` as `request-authentication` defines. The routes are
`POST /api/device/register` and `POST /api/device/ticket`.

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
database and the end of the deadline of the use case.

#### Scenario: Use case deadline
- **WHEN** the use case does not finish before `HTTP_REGISTER_DEVICE_TIMEOUT` (default 3s) or `HTTP_ISSUE_DEVICE_TICKET_TIMEOUT` (default 1s)
- **THEN** IAM answers 503 `busy` with `Retry-After: 1`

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

### Requirement: Forwarding headers are not trusted
IAM SHALL NOT trust `X-Forwarded-For` or similar headers for the client IP by
default.

#### Scenario: Spoofed header
- **WHEN** a client sends `X-Forwarded-For: 10.0.0.1`
- **THEN** the access log records the IP of the TCP peer
