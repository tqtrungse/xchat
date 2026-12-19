# Proposal

## Why

An access token proves the user, not the device. `POST /api/device/ticket` only
checks that `device_id` belongs to the user of the token and that the device is
active. Thus an attacker with a token from SIM swap and a known `device_id` can
get a ticket for an old active device without its identity private key. The
password does not protect this path, because login uses passwordless SMS OTP.

## What Changes

- `POST /api/device/ticket` requires `timestamp` and `signature` together with
  `device_id`.
- The device signs the 32-byte message `token_id(16) || device_id(8, LE) ||
  timestamp(8, LE)` with its Ed25519 identity private key.
- IAM verifies the signature with the stored identity public key of the device
  after the ownership, revocation, and state checks.
- IAM accepts only a timestamp that is positive Unix seconds and within 30
  seconds of the IAM clock.
- **BREAKING** (API): a client that sends only `device_id` gets 400
  `invalid_request`.

## Capabilities

### New Capabilities

### Modified Capabilities

- `device-ticket`: the ticket request includes a timestamp and an Ed25519
  signature over the token ID, device ID, and timestamp.

## Impact

- Code: `services/internal/shared/ticket` (canonical signing message),
  `internal/application/device/issueticket` (payload and verification), route
  and use case tests.
- API: new request fields `timestamp` and `signature`; no new response or error
  code.
- Database and configuration: no change.
