# Design

## Context

See proposal.md for the motivation. Today the register use case calls the
`PasswordHasher` port. Its bcrypt adapter limits concurrent work with slots and
returns `ErrPasswordHasherBusy` and `ErrPasswordTooLong`. The column
`users.password_hash` is `binary(60)`. bcrypt is too slow to run while the user row
is locked, so the existing-user path verifies the credentials before the
transaction. Then, under the user lock, it compares the stored username, hash, and
phone hash again, and answers `ErrBusy` if one changed.

## Goals / Non-Goals

**Goals:**
- Replace bcrypt with HMAC-SHA256 and a versioned pepper.
- Keep the request, the response, and the error codes of the API unchanged.
- Verify the credentials of an existing user on the locked user row, and remove
  the second comparison of the credentials.

**Non-Goals:**
- Rehash an old-version hash with the current pepper after a successful check.
  Old peppers stay in the key ring until a later change adds the rehash.
- A legacy path for hashes in the old bcrypt format (see Decision 5).
- Client work: the Argon2id derivation is already in `password-credential`.

## Decisions

### 1. HMAC-SHA256 with a pepper, not a fast unkeyed hash
`SHA-256(credential)` also stops pass-the-hash after a database dump, but a dump
then still allows offline guesses. The pepper removes offline guesses for an
attacker who has only the database. Alternative: keep bcrypt and add a pepper. It
keeps the CPU cost and the busy path, and gives little extra protection because
Argon2id already sets the cost of a guess.

### 2. Key ring in configuration
The AWS Secrets Manager secret that `PASSWORD_PEPPER_SECRET_ID` names holds
`version:base64` pairs separated by commas, for example `1:<base64>,2:<base64>`.
IAM reads it at start, as it reads the ticket signing key ring. The configuration
holds only the ID of the secret. `PASSWORD_PEPPER_CURRENT` holds the version for
new hashes. It stays in the configuration, because it is not secret, and a
rotation changes it in a second step, after each instance has the new pepper. Alternative: one key without a version. It makes a rotation impossible
without a reset of all users.

### 3. Store the version in a column
Add `users.password_key_version tinyint unsigned NOT NULL`. Change
`users.password_hash` to `binary(32)` with `CHECK (length(password_hash) = 32)`.
The verification reads the version from the locked row (see Decision 7).

### 4. Port shape
`PasswordHasher.Hash(credential) (hash []byte, version uint8, err error)` and
`PasswordHasher.Verify(credential, hash []byte, version uint8) error`. The methods
lose the `ctx` argument, because they no longer wait. `ErrPasswordHasherBusy` and
`ErrPasswordTooLong` go away. A new error `ErrPasswordKeyUnknown` covers a stored
version without a key, and the use case maps it to `ErrInternal`.

### 5. No legacy path (assumption to confirm)
The client derivation already changed from SHA-256 to Argon2id with a new salt, so
the old hashes cannot match a new client in any case. This design assumes that IAM
has no production users. The migration therefore empties the users and devices of
each non-production database. If production users exist, stop and add a legacy
path before this change.

### 6. Constant-time check
`Verify` uses `hmac.Equal`. The use case still runs the check before it compares
the username and the phone hash, so the response time does not show the cause.

### 7. Verify inside the transaction, keep the non-locking first read
An HMAC takes microseconds, so the lock time does not change in a measurable way.
The flow of an existing user becomes:

```
read user (no lock) → TX{ lock user → verify on the locked row → state → device → count → insert }
```

The verification uses the row that the transaction holds, so the credentials cannot
change between the check and the insert. The second comparison and its `ErrBusy`
go away. The new-user path also computes the hash inside its transaction, so both
paths have the same shape.

The first read stays outside the transaction and takes no lock. It selects the
path. Alternative: start the transaction with `SELECT ... FOR UPDATE` for each
request. For a user ID without a row, InnoDB in REPEATABLE READ then takes a gap
lock. UUIDv7 user IDs increase, so each new user falls in the same gap at the end of
the primary key. Two first registrations at the same time then hold the same gap,
each insert waits for the gap lock of the other, and InnoDB ends one with a
deadlock. With the first read, a new user path has only inserts, and a locking
read for an existing user finds the row and locks only that record. Another
alternative, READ COMMITTED for this transaction, needs a change of
`pkg/database/sql` and a new review of the read view comment in `lockAndCheck`.

## Risks / Trade-offs

- [The pepper leaks with the database] → The cost of a guess falls back to one
  Argon2id run. Keep the pepper only in the secret manager, and rotate it with a new
  version after an incident.
- [A client sends a weak credential, for example SHA-256 without Argon2id] → The
  server cannot detect it. The test vectors in `password-credential` and a release
  check on each client reduce this risk.
- [A later change removes the first read and locks a missing row] → Gap-lock
  deadlocks between new users (see Decision 7). Keep a comment at the first read
  that states this reason.
- [A pepper version is removed too early] → The users of that version get 500 on
  register. Remove a version only after no row uses it:
  `SELECT COUNT(*) FROM users WHERE password_key_version = <v>`.

## Migration Plan

1. Merge the code and the schema change together.
2. For each environment: stop IAM, empty `devices` and `users` (see Decision 5),
   apply the schema with `task iam:dbmigrate`, set the pepper settings, start IAM.
3. Rollback: deploy the previous version and apply its schema. The rows made with
   the new format do not work with bcrypt, so empty the tables again.
