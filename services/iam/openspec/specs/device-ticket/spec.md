# device-ticket Specification

## Purpose

Defines `POST /api/device/ticket`: IAM gives a registered device a short-lived
signed ticket and the public data of the hub, so that the device can connect to
the hub.

## Requirements

### Requirement: Ticket request rate limit
IAM SHALL limit the rate of ticket requests for each user with a token bucket.
A rejected request SHALL NOT use a token, and SHALL NOT reach the use case.

#### Scenario: User exceeds the rate limit
- **WHEN** a user sends more ticket requests than the burst in the configured
  interval allows
- **THEN** IAM answers 429 `too_many_requests` with a `Retry-After` header, and
  does not call the use case

#### Scenario: Limiter table is full
- **WHEN** the limiter has no free bucket for a new user
- **THEN** IAM answers 503 `busy` with a random `Retry-After` from 5 to 10
  seconds, and counts the rejection as `iam_issue_ticket_rate_limit_capacity`,
  apart from `iam_issue_ticket_rate_limit`
- **AND** the random value spreads the retries, so that the users who wait do
  not all retry in the same second

### Requirement: Limiter table size check at start
When `HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_PEAK_USERS_PER_SECOND` is more than
zero, IAM SHALL NOT start if the maximum number of buckets is less than this
value multiplied by the refill interval in seconds. The check SHALL use the
effective values, with the defaults of the limiter, and SHALL run before the
database opens. A negative value SHALL stop the start.

#### Scenario: Table too small for the peak
- **WHEN** the peak is 10 users per second, the interval is 5 seconds, and the
  maximum number of buckets is 49
- **THEN** IAM does not start

### Requirement: Ticket request
The client SHALL send `device_id`, `timestamp`, and `signature` as JSON fields.
`device_id` MUST be a nonzero unsigned 64-bit integer in decimal form.
`signature` MUST be standard base64 of exactly 64 bytes.

#### Scenario: Device ID that is not a number
- **WHEN** `device_id` is `"abc"`, `"0"`, or empty
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Missing or malformed request field
- **WHEN** `timestamp` is absent or not an integer, or `signature` is absent or does not decode to 64 bytes
- **THEN** IAM answers 400 `invalid_request`

### Requirement: Device of the caller only
IAM SHALL issue a ticket only for a device that exists, is not deleted, and
belongs to the user of the token. A missing device and a device of another user
SHALL give the same response.

#### Scenario: Device of another user
- **WHEN** the device belongs to another user
- **THEN** IAM answers 404 `device_not_found`

#### Scenario: Deleted device
- **WHEN** the device is deleted
- **THEN** IAM answers 404 `device_not_found`

### Requirement: Revoked token
IAM SHALL reject a ticket request with 401 `invalid_token` and the description
`failed to verify token` when `revoked_tokens` has a row for the token ID with
`expires_at` later than the current database time. IAM SHALL NOT sign a ticket
for a revoked token. IAM SHALL NOT reject the request when the row has
`expires_at` not later than the current database time.

#### Scenario: Token ID in revoked_tokens
- **WHEN** a client asks for a ticket with a valid, unexpired token whose
  `ext.token_id` has a row in `revoked_tokens` with `expires_at` later than the
  current database time
- **THEN** IAM answers 401 `invalid_token` with the description `failed to verify token`
- **AND** IAM does not sign a ticket

#### Scenario: Expired revocation row
- **WHEN** the device and the user are active, and the row for the token ID has
  `expires_at` not later than the current database time
- **THEN** IAM issues the ticket

#### Scenario: Revoked token on a locked device
- **WHEN** the token is revoked and the device or its user is locked
- **THEN** IAM answers 401 `invalid_token`, not 403 `device_inactive`

#### Scenario: Revoked token with a device of another user
- **WHEN** the token is revoked and the device belongs to another user
- **THEN** IAM answers 404 `device_not_found`

#### Scenario: Revoked token with an invalid device ID
- **WHEN** the token is revoked and `device_id` is not a nonzero unsigned 64-bit integer
- **THEN** IAM answers 400 `invalid_request`

### Requirement: Active user and device
IAM SHALL issue a ticket only if the user and the device are both active.

#### Scenario: Locked device or locked user
- **WHEN** the device or its user is locked
- **THEN** IAM answers 403 `device_inactive`

### Requirement: Ticket response
On success, IAM SHALL answer 200 with `ticket` (standard base64) and `hub`, the
public descriptor of the hub: `address`, `audience`, `key_id`, `public_key`
(base64), `protocol`, and `version`.

#### Scenario: Active device
- **WHEN** an active device of an active user asks for a ticket
- **THEN** IAM answers 200 with a ticket and the hub descriptor

### Requirement: Ticket claims
Each ticket SHALL contain a random 16-byte ticket ID, the device ID, the issue time
and the expiry time in Unix seconds, the identity public key of the device, and the
audience, key ID, X25519 public key, and wire version of the hub. The lifetime
SHALL be at most 15 seconds.

#### Scenario: Ticket lifetime
- **WHEN** IAM issues a ticket at time T
- **THEN** the expiry is T + 15 seconds

#### Scenario: Two tickets for one device
- **WHEN** a device asks two times
- **THEN** the two tickets have different ticket IDs

### Requirement: Ticket wire format
The ticket SHALL be `version(1) | key_id(1) | payload_len(2, LE) | payload | signature(64)`
with version 2. The payload is, in order and little-endian:
`ticket_id(16) | device_id(8) | issued_at(8) | expires_at(8) | identity_pub(32) |
audience_len(2) | audience | hub_key_id(4) | hub_public_key(32) | hub_wire_version(1)`.

#### Scenario: Hub parses a ticket
- **WHEN** the hub reads the first 4 bytes
- **THEN** it finds the version 2, the signing key ID, and the payload length

### Requirement: Ticket signature
IAM SHALL sign the ticket with Ed25519. The signed message is the signing domain
`xxx/iam/ticket-signature/v1` followed by one zero byte, then the header and the
payload. The key ID in the header names the signing key, so the hub can rotate keys.

#### Scenario: Signature from another context
- **WHEN** an attacker reuses an Ed25519 signature of the same key over the same bytes without the domain
- **THEN** the hub rejects the ticket, because the domain is not in the signed message

### Requirement: Validation before signing
IAM SHALL check the claims before it signs: a nonzero ticket ID, device ID, and hub
key ID; a valid identity key; a valid hub key that is not a low-order point; a hub
audience of 1 to 128 printable ASCII bytes; and the supported wire version.

#### Scenario: Stored identity key is not valid
- **WHEN** the stored identity key of the device is not a valid Ed25519 key
- **THEN** IAM does not sign and answers 500 `internal_error`

### Requirement: The ticket buffer is a secret
IAM SHALL clear the memory of the ticket after it writes the response.

#### Scenario: Response is written
- **WHEN** IAM has sent the response, or the client has left
- **THEN** IAM sets the bytes of the ticket buffer to zero

### Requirement: Ticket request signature
IAM SHALL verify an Ed25519 signature over the 32-byte message `token_id(16) ||
device_id(8, little-endian) || timestamp(8, little-endian)` with the stored
identity public key of the device. `token_id` is the raw 16-byte token ID,
`device_id` is the 64-bit device ID, and `timestamp` is Unix seconds. IAM SHALL
verify after the ownership, revocation, and state checks.

#### Scenario: Valid signature
- **WHEN** an active device signs the token ID, its device ID, and a valid timestamp with its identity private key
- **THEN** IAM answers 200 with a ticket

#### Scenario: Wrong signature
- **WHEN** the signature does not verify with the stored identity public key
- **THEN** IAM answers 400 `invalid_request`
- **AND** IAM does not sign a ticket

#### Scenario: Signature for another token, device, or timestamp
- **WHEN** the signature was made over a different token ID, device ID, or timestamp
- **THEN** IAM answers 400 `invalid_request`
- **AND** IAM does not sign a ticket

#### Scenario: Invalid signature on a foreign device
- **WHEN** the device belongs to another user and the signature does not verify
- **THEN** IAM answers 404 `device_not_found`

#### Scenario: Invalid signature with a revoked token
- **WHEN** the token is revoked and the signature does not verify
- **THEN** IAM answers 401 `invalid_token` with the description `failed to verify token`

#### Scenario: Invalid signature on an inactive device
- **WHEN** the device or its user is locked and the signature does not verify
- **THEN** IAM answers 403 `device_inactive`

#### Scenario: Stored identity key is invalid
- **WHEN** the stored identity public key of the device is not a valid Ed25519 key
- **THEN** IAM answers 500 `internal_error`
- **AND** IAM does not sign a ticket

### Requirement: Ticket request timestamp
IAM SHALL accept a ticket request timestamp only when it is positive Unix seconds
and differs from the IAM clock by at most 30 seconds. IAM SHALL answer 400
`invalid_request` for a timestamp outside this window. The client SHALL choose
`timestamp` before it signs the request, sign that value, and send the same
value in the JSON body.

#### Scenario: Client chooses the timestamp before signing
- **WHEN** the client builds a ticket request
- **THEN** it chooses the timestamp before it signs the message
- **AND** it signs that timestamp and sends the same value in the JSON body

#### Scenario: Timestamp too old
- **WHEN** `timestamp` is more than 30 seconds before the IAM clock
- **THEN** IAM answers 400 `invalid_request`
- **AND** IAM does not sign a ticket

#### Scenario: Timestamp too far in the future
- **WHEN** `timestamp` is more than 30 seconds after the IAM clock
- **THEN** IAM answers 400 `invalid_request`
- **AND** IAM does not sign a ticket

#### Scenario: Non-positive timestamp
- **WHEN** `timestamp` is zero or negative
- **THEN** IAM answers 400 `invalid_request`
- **AND** IAM does not sign a ticket
