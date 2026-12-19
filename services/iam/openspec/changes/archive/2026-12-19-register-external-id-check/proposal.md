# Proposal

## Why

`users.external_id` stores the identity provider `sub` of the user, but the
existing-user register path does not check it. A token with the same
`ext.user_id` and a different `sub` can add a device to that user. Register must
verify that the token subject matches the stored external ID.

## What Changes

- For an existing user, `POST /api/device/register` compares the token `sub`
  (`identity.ExternalID`) with `users.external_id` in constant time together
  with the credential, username, and phone hash.
- A mismatch gives the same 400 `invalid_request` response as the other
  credential mismatches and counts as a failed credential check.
- The new-user path and the database schema do not change.

## Capabilities

### New Capabilities

### Modified Capabilities

- `device-registration`: the existing-user check also requires the token `sub`
  to equal the stored `users.external_id`; the failed-attempt counter includes
  this mismatch.

## Impact

- Code: `internal/application/device/register` (identity comment, use case,
  tests).
- API: no request or response change.
- Database and configuration: no change.
