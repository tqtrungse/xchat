# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
