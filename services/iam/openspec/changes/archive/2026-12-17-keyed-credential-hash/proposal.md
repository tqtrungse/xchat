# Proposal

## Why

The client now derives the credential with Argon2id (see `password-credential`).
Thus each password guess already costs one Argon2id run, and the slow bcrypt on the
server adds little protection. bcrypt costs about 250 ms of CPU for each register
request, so it limits the throughput and gives a CPU denial-of-service path to any
holder of a token. A copy of the database also lets a former insider test
password guesses offline. A keyed hash with a secret key outside the database
closes that path and removes the CPU cost.

## What Changes

- IAM stores `HMAC-SHA256(pepper, credential)` instead of bcrypt of the credential.
- The pepper is a secret key that IAM reads from AWS Secrets Manager at start. It
  is not in the database, not in the configuration, and not in the repository. Each key has a version, and IAM
  stores the version with each hash.
- IAM checks the hash with a constant-time comparison.
- IAM removes the limit of concurrent hash operations. A register request no longer
  gets 503 `busy` because of the password hasher.
- For an existing user, IAM checks the credentials inside the register transaction,
  on the locked user row. The second comparison of the credentials and its 503
  `busy` answer go away.
- **BREAKING** (data): the `users.password_hash` column changes from 60 to 32 bytes,
  and the table gets the column `password_key_version`. Hashes in the old format
  stop working.

## Capabilities

### New Capabilities

### Modified Capabilities

- `password-credential`: the storage requirement changes from a slow salted hash to
  a keyed hash with a versioned server key; the bounded hash work requirement goes
  away; new requirements for the server key.
- `service-runtime`: the start validates the pepper keys before the database opens.
- `device-registration`: the requirement for a concurrent change of the credentials
  goes away; a new requirement states that the check uses the current credentials.

## Impact

- Code: `internal/infrastructure/crypto` (new keyed hasher, bcrypt removed),
  `internal/application/device/register` (port, errors, input check),
  `internal/domain/user` (key version), `internal/infrastructure/mysql/user`,
  `cmd/bootstrap` (config), `scripts/local/iam.sh` (local pepper).
- Database: migration of the `users` table with ridgepole.
- Configuration: new keys `PASSWORD_PEPPER_SECRET_ID` and `PASSWORD_PEPPER_CURRENT`.
- API: no change of the request or the response format.
