# Design

## Context

See proposal.md. `POST /api/device/ticket` currently accepts only `device_id`.
The use case reads the device owner, token revocation, and device state, then
signs a ticket that includes the stored identity public key. It does not check
that the caller holds the identity private key.

## Goals / Non-Goals

**Goals:**
- Require proof of possession of the device identity private key for each
  ticket request.
- Bind the signature to the access token, device, and a short time window.
- Keep the response and the error codes unchanged.

**Non-Goals:**
- Bind other device routes or the approval flow in this change.
- Add a server nonce store or challenge endpoint. The timestamp limits replay
  without server state.
- Change the ticket wire format or the hub protocol.

## Decisions

### 1. Canonical message is 32 fixed bytes
The message is `token_id(16) || device_id(8, little-endian) ||
timestamp(8, little-endian)`. Token ID is the raw 16-byte UUID from
`ext.token_id`; device ID is the 64-bit numeric value; timestamp is Unix
seconds. Fixed widths make the concatenation unambiguous. Little-endian matches
the ticket payload. The helper is in `services/internal/shared/ticket` so the
client contract and tests share one definition.

### 2. Timestamp window is 30 seconds
IAM accepts a positive Unix timestamp from 30 seconds before to 30 seconds after
its clock. This bounds replay of a captured signature and tolerates small clock
skew. The token ID in the message makes a signature invalid for another token.
A replay inside the window needs the same valid token and device ID; the rate
limiter still applies. Alternative: a server-issued nonce. It needs an extra
round trip and storage, and is not necessary for this access token lifetime.

### 3. Verify after ownership, revocation, and state checks
Field shape checks happen before the database read: invalid `device_id`,
timestamp, or signature length gives 400 `invalid_request`. IAM reads the
device next. It checks ownership, token revocation, and active state in the
existing order, so a missing or foreign device gives 404, a revoked token gives
401, and an inactive device gives 403. Only then it validates the stored
identity public key and verifies the signature; a bad signature gives 400
`invalid_request`. A stored key that is not a valid Ed25519 key is a server
error and gives 500 `internal_error` without a ticket. This order keeps the
existing non-disclosure behavior for devices of another user.

### 4. Shared Ed25519 verification helper
`services/internal/shared/ticket` owns both the canonical message and Ed25519
verification. `ticket.VerifyRequestSignature` calls `ticket.ValidateIdentity`
before `ed25519.Verify`; the first call rejects a stored key of the wrong length
or a non-canonical point and prevents a panic or an invalid-key acceptance from
`ed25519.Verify`. A stored invalid key returns `ticket.ErrIdentityPubInvalid`,
and a bad signature returns `ticket.ErrRequestSignatureInvalid`; the use case
maps them to 500 `internal_error` and 400 `invalid_request`. The use case
still checks the signature length before the database read with
`ticket.RequestSignatureSize`. No new port is needed, because verification has
no external side effect and is fast.

## Risks / Trade-offs

- [A signature replays within 30 seconds] → The token ID and timestamp are in
  the message, TLS protects the channel, and the user rate limiter limits
  tickets. A later change can add a nonce or one-time challenge if needed.
- [A client clock is more than 30 seconds off] → The client gets 400
  `invalid_request`. Clients must use a trusted time source; the error does not
  disclose the server time.
- [The identity private key leaks] → The attacker can sign as the device. Keep
  the key in secure hardware storage and lock the device when a user reports a
  compromise.
- [A stored identity key is invalid] → IAM answers 500 and logs the cause, as
  the existing validation-before-signing requirement states.

## Migration Plan

1. Merge the shared message helper, payload, use case, and tests with the
   OpenSpec change.
2. Update every client to send `timestamp` and `signature`. The change is
   breaking for old clients; deploy clients and IAM together.
3. Rollback: deploy the previous IAM and clients together. No database change.
