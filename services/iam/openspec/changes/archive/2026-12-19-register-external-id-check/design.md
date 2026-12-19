# Design

## Context

See proposal.md. `Identity` carries `UserID`, `ExternalID`, and `PhoneHash` from
the verified token. For an existing user, `verifyCredentials` checks the
credential, username, and phone hash on the locked user row. An external ID
mismatch must use the same rejection path.

## Goals / Non-Goals

**Goals:**
- Reject a token whose `sub` does not match the stored `users.external_id`.
- Keep the response indistinguishable from other credential mismatches.
- Keep the check on the locked user row.

**Non-Goals:**
- Change how IAM creates `external_id` for a new user.
- Add a schema or API change.
- Add a separate rejection metric or error code.

## Decisions

### 1. Compare in `verifyCredentials` with the locked row
`lockAndCheck` already reads the locked user row and calls `verifyCredentials`.
Pass `identity` to that function and compare `identity.ExternalID` with
`storedUser.ExternalID` using `subtle.ConstantTimeCompare`, in the same
`identityOK` expression as the username and phone hash. The credential check
still runs first in all cases, so response time does not show which value is
wrong.

### 2. Reuse the invalid-request and failed-attempt behavior
A mismatch sets `identityOK` to false, so `verifyCredentials` returns
`ErrRequestInvalid`. The existing path records a failed credential check,
answers 400 `invalid_request`, and marks `ErrCredentialsRejected` for the
existing metric. No new error or metric is necessary.

### 3. New users already store the token subject
`createUser` writes `identity.ExternalID` to `users.external_id`. This change
only reads and compares that column for existing users. No migration is needed.

## Risks / Trade-offs

- [The identity provider changes a user's `sub`] → The register request gets
  400 `invalid_request` and increases the failed-attempt count. The user must
  recover or the identity provider mapping must be fixed.
- [The external ID is not logged] → The existing log and rejection path do not
  include the external ID, so personal data does not enter logs.
- [A timing side channel from compare lengths] → The response already hides
  which identity field mismatches, and the credential check runs in all cases.
  `subtle.ConstantTimeCompare` avoids a byte-by-byte comparison.
